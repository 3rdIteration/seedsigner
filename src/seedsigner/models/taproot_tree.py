"""
Reads the script tree behind a taproot output or input (BIP-341, BIP-371), and reduces it
to a template that can be compared between the two.

Why a template: a taproot wallet with a script tree derives fresh keys, and so a fresh
tree, for every address. Rebuilding a change output's scriptPubKey from our internal key
and the tree the psbt supplies proves only that our key *can* spend the output. It says
nothing about who else can: an attacker can pair our internal key with a leaf that pays
them. What tells real change from that is whether its tree is the one the wallet being
spent from uses, with only the address index changed. See
PSBTParser._match_taproot_tree_change.

Nothing here derives keys or decides ownership; the caller supplies a function that names
the keys it recognizes.
"""
from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
from typing import Callable, Hashable

from embit import compact, hashes


# PSBT_OUT_TAP_TREE. embit leaves it unparsed, in the output scope's `unknown` map.
PSBT_OUT_TAP_TREE = b"\x06"

# BIP-341's limit on the length of a merkle path
MAX_DEPTH = 128



class TapTreeError(ValueError):
    """The bytes do not describe one complete, valid script tree."""



@dataclass(frozen=True)
class Leaf:
    version: int
    script: bytes

    @property
    def hash(self) -> bytes:
        return hashes.tagged_hash(
            "TapLeaf", bytes([self.version]) + compact.to_bytes(len(self.script)) + self.script
        )



@dataclass(frozen=True)
class Branch:
    left: Leaf | Branch
    right: Leaf | Branch
    hash: bytes



def _branch_hash(a: bytes, b: bytes) -> bytes:
    return hashes.tagged_hash("TapBranch", min(a, b) + max(a, b))


def _join(left: Leaf | Branch, right: Leaf | Branch) -> Branch:
    return Branch(left, right, _branch_hash(left.hash, right.hash))


def _check_leaf_version(version: int):
    # Odd values can't be encoded in a control block; 0x50 is reserved for the annex
    if version & 1 or version == 0x50:
        raise TapTreeError(f"Invalid leaf version {version:#04x}")



def parse_tap_tree(raw: bytes) -> Leaf | Branch:
    """
    PSBT_OUT_TAP_TREE: the leaves in depth-first order, each as a depth byte, a leaf
    version byte, and a length-prefixed script. Raises TapTreeError unless they form
    exactly one complete tree.
    """
    stream = BytesIO(raw)

    # pending[d] holds a finished subtree at depth d that is waiting for its sibling
    pending: list = []
    while True:
        head = stream.read(2)
        if not head:
            break
        if len(head) != 2:
            raise TapTreeError("Truncated leaf")
        depth, version = head
        if depth > MAX_DEPTH:
            raise TapTreeError(f"Leaf depth {depth} is past the limit")
        _check_leaf_version(version)
        try:
            length = compact.read_from(stream)
        except Exception:
            raise TapTreeError("Truncated script length")
        script = stream.read(length)
        if len(script) != length:
            raise TapTreeError("Truncated script")

        node: Leaf | Branch = Leaf(version, script)
        if depth + 1 < len(pending):
            raise TapTreeError("Leaves are not in depth-first order")
        while len(pending) > depth and pending[depth] is not None:
            node = _join(pending.pop(), node)
            if depth == 0:
                raise TapTreeError("Leaf outside the tree")
            depth -= 1
        while len(pending) <= depth:
            pending.append(None)
        pending[depth] = node

    if len(pending) != 1 or pending[0] is None:
        raise TapTreeError("Incomplete tree")
    return pending[0]



def tree_from_leaf_scripts(leaf_scripts: dict, internal_key: bytes, merkle_root: bytes) -> Leaf | Branch:
    """
    Rebuilds an input's whole tree from its PSBT_IN_TAP_LEAF_SCRIPT entries (control block
    => script + leaf version byte).

    Every leaf must prove itself against merkle_root, which the caller has already tied to
    the coin's scriptPubKey. Raises TapTreeError if any does not, or if a leaf the merkle
    paths point to was left out: a partial tree can't be compared with anything.
    """
    leaves: dict = {}
    children: dict = {}
    for control_block, value in leaf_scripts.items():
        path = control_block[33:]
        if len(control_block) < 33 or len(path) % 32 or len(path) // 32 > MAX_DEPTH or not value:
            raise TapTreeError("Malformed control block")
        if control_block[1:33] != internal_key:
            raise TapTreeError("Control block is for another internal key")
        version = value[-1]
        _check_leaf_version(version)
        if control_block[0] & 0xFE != version:
            raise TapTreeError("Control block and leaf disagree on the leaf version")

        leaf = Leaf(version, value[:-1])
        leaves[leaf.hash] = leaf
        node_hash = leaf.hash
        for i in range(0, len(path), 32):
            sibling = path[i:i + 32]
            parent = _branch_hash(node_hash, sibling)
            children[parent] = (node_hash, sibling)
            node_hash = parent
        if node_hash != merkle_root:
            raise TapTreeError("Leaf is not in the tree the input commits to")

    # One subtree can appear many times over: a leaf whose merkle path repeats a hash
    # describes up to 2^128 leaves in a few kilobytes. Each distinct node is built once.
    built: dict = {}

    def _build(node_hash: bytes) -> Leaf | Branch:
        if node_hash not in built:
            if node_hash in children:
                left, right = children[node_hash]
                built[node_hash] = _join(_build(left), _build(right))
            elif node_hash in leaves:
                built[node_hash] = leaves[node_hash]
            else:
                raise TapTreeError("The input does not supply every leaf")
        return built[node_hash]

    return _build(merkle_root)



def _script_items(script: bytes):
    """(opcode, pushed bytes or None) for each operation. Raises TapTreeError on a truncated push."""
    pos = 0
    while pos < len(script):
        opcode = script[pos]
        pos += 1
        if 0x01 <= opcode <= 0x4B:
            length = opcode
        elif opcode in (0x4C, 0x4D, 0x4E):  # OP_PUSHDATA1, 2, 4
            width = {0x4C: 1, 0x4D: 2, 0x4E: 4}[opcode]
            if pos + width > len(script):
                raise TapTreeError("Truncated push length")
            length = int.from_bytes(script[pos:pos + width], "little")
            pos += width
        else:
            yield opcode, None
            continue
        if pos + length > len(script):
            raise TapTreeError("Truncated push")
        yield opcode, script[pos:pos + length]
        pos += length



def template(tree: Leaf | Branch, name_key: Callable[[bytes], Hashable | None]) -> bytes:
    """
    A digest of the tree with each key it recognizes replaced by a name that is the same
    at every address of one wallet. Two trees have the same digest only if they have the
    same shape, leaf versions, and scripts, apart from those keys. name_key is given each
    pushed value and returns its name, or None for data it does not recognize, which then
    counts byte for byte.

    A branch's two sides are put in a fixed order: BIP-341 sorts them by hash, so which
    side a subtree is on changes from address to address and means nothing.
    """
    digests: dict = {}  # by node hash, so a repeated subtree is only read once

    def _digest(node: Leaf | Branch) -> bytes:
        if node.hash not in digests:
            if isinstance(node, Branch):
                data = b"branch" + b"".join(sorted((_digest(node.left), _digest(node.right))))
            else:
                items = []
                for opcode, pushed in _script_items(node.script):
                    name = name_key(pushed) if pushed is not None else None
                    items.append((opcode, "key", name) if name is not None else (opcode, "data", pushed))
                data = b"leaf" + repr((node.version, items)).encode()
            digests[node.hash] = hashes.sha256(data)
        return digests[node.hash]

    return _digest(tree)
