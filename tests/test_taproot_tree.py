"""
taproot_tree: reading script trees and reducing them to comparable templates. How
PSBTParser uses them is covered by the TX-09.taptree_* vectors in test_psbt_test_suite.py
and by test_psbt_change_paths.py.
"""
import pytest

from embit import compact

from seedsigner.models import taproot_tree
from seedsigner.models.taproot_tree import Branch, Leaf, TapTreeError, parse_tap_tree, template, tree_from_leaf_scripts


KEY_A, KEY_B, KEY_C = (bytes([i]) * 32 for i in (1, 2, 3))
INTERNAL = b"\x09" * 32


def pk(key: bytes) -> bytes:
    return b"\x20" + key + b"\xac"


def record(depth: int, script: bytes, version: int = 0xC0) -> bytes:
    return bytes([depth, version]) + compact.to_bytes(len(script)) + script


def leaf_scripts(tree) -> dict:
    """The PSBT_IN_TAP_LEAF_SCRIPT entries for a whole tree."""
    entries = {}
    def _walk(node, path):
        if isinstance(node, Branch):
            _walk(node.left, node.right.hash + path)
            _walk(node.right, node.left.hash + path)
        else:
            entries[bytes([node.version]) + INTERNAL + path] = node.script + bytes([node.version])
    _walk(tree, b"")
    return entries


class TestParseTapTree:
    def test_single_leaf(self):
        assert parse_tap_tree(record(0, pk(KEY_A))) == Leaf(0xC0, pk(KEY_A))


    def test_unbalanced_tree(self):
        tree = parse_tap_tree(record(1, pk(KEY_A)) + record(2, pk(KEY_B)) + record(2, pk(KEY_C)))
        assert tree.left == Leaf(0xC0, pk(KEY_A))
        assert (tree.right.left, tree.right.right) == (Leaf(0xC0, pk(KEY_B)), Leaf(0xC0, pk(KEY_C)))


    @pytest.mark.parametrize("raw", [
        b"",
        b"\x00",                                                 # half a header
        record(0, pk(KEY_A))[:-1],                               # truncated script
        b"\x00\xc0",                                             # no script length
        record(1, pk(KEY_A)),                                    # a leaf with no sibling
        record(0, pk(KEY_A)) + record(0, pk(KEY_B)),             # two roots
        record(1, pk(KEY_A)) + record(1, pk(KEY_B)) + record(1, pk(KEY_C)),
        record(2, pk(KEY_A)) + record(1, pk(KEY_B)),             # not depth-first
        record(129, pk(KEY_A)),
        record(0, pk(KEY_A), version=0xC1),
        record(0, pk(KEY_A), version=0x50),
    ])
    def test_refuses_anything_but_one_complete_tree(self, raw):
        with pytest.raises(TapTreeError):
            parse_tap_tree(raw)



class TestTreeFromLeafScripts:
    TREE = parse_tap_tree(record(1, pk(KEY_A)) + record(2, pk(KEY_B)) + record(2, pk(KEY_C)))

    def test_rebuilds_the_tree(self):
        assert tree_from_leaf_scripts(leaf_scripts(self.TREE), INTERNAL, self.TREE.hash).hash == self.TREE.hash


    def test_refuses_a_missing_leaf(self):
        """What a hidden leaf says is exactly what the comparison is for."""
        entries = leaf_scripts(self.TREE)
        entries.popitem()
        with pytest.raises(TapTreeError, match="every leaf"):
            tree_from_leaf_scripts(entries, INTERNAL, self.TREE.hash)


    def test_refuses_no_leaves(self):
        with pytest.raises(TapTreeError):
            tree_from_leaf_scripts({}, INTERNAL, self.TREE.hash)


    def test_refuses_a_leaf_from_another_tree(self):
        entries = leaf_scripts(self.TREE)
        entries.update(leaf_scripts(Leaf(0xC0, pk(b"\x07" * 32))))
        with pytest.raises(TapTreeError, match="not in the tree"):
            tree_from_leaf_scripts(entries, INTERNAL, self.TREE.hash)


    def test_refuses_another_internal_key(self):
        with pytest.raises(TapTreeError, match="internal key"):
            tree_from_leaf_scripts(leaf_scripts(self.TREE), KEY_A, self.TREE.hash)


    def test_repeated_subtrees_do_not_blow_up(self):
        """
        One leaf whose merkle path is its own hash, 128 times over, describes a complete
        tree of 2^128 leaves in about 4 KB. Anyone can send dust to such a tree.
        """
        leaf = Leaf(0xC0, pk(KEY_A))
        node_hash, path = leaf.hash, b""
        for _ in range(taproot_tree.MAX_DEPTH):
            path += node_hash
            node_hash = taproot_tree._branch_hash(node_hash, node_hash)
        entries = {b"\xc0" + INTERNAL + path: leaf.script + b"\xc0"}

        tree = tree_from_leaf_scripts(entries, INTERNAL, node_hash)
        assert tree.hash == node_hash
        assert len(template(tree, lambda pushed: None)) == 32



class TestTemplate:
    def names(self, **keys):
        return {key: name for name, key in keys.items()}.get


    def test_same_shape_with_other_keys_matches(self):
        address_1 = parse_tap_tree(record(1, pk(KEY_A)) + record(1, pk(KEY_B)))
        address_2 = parse_tap_tree(record(1, pk(KEY_C)) + record(1, pk(INTERNAL)))
        assert template(address_1, self.names(us=KEY_A, them=KEY_B)) == template(address_2, self.names(us=KEY_C, them=INTERNAL))


    def test_side_does_not_matter(self):
        names = self.names(us=KEY_A, them=KEY_B)
        assert (template(parse_tap_tree(record(1, pk(KEY_A)) + record(1, pk(KEY_B))), names)
                == template(parse_tap_tree(record(1, pk(KEY_B)) + record(1, pk(KEY_A))), names))


    @pytest.mark.parametrize("other", [
        record(0, pk(KEY_B)),                                    # a key nobody recognizes
        record(0, pk(KEY_A) + b"\x51"),                          # another opcode
        record(0, pk(KEY_A), version=0xC2),                      # another leaf version
        record(1, pk(KEY_A)) + record(1, pk(KEY_A)),             # another shape
    ])
    def test_any_other_difference_counts(self, other):
        names = self.names(us=KEY_A)
        assert template(parse_tap_tree(record(0, pk(KEY_A))), names) != template(parse_tap_tree(other), names)


    def test_unrecognized_data_cannot_pose_as_a_name(self):
        """A pushed value equal to a name's text must not read as that key."""
        plain = template(Leaf(0xC0, b"\x02us\xac"), lambda pushed: None)
        named = template(Leaf(0xC0, pk(KEY_A)), self.names(us=KEY_A))
        assert plain != named


    def test_truncated_push_is_refused(self):
        with pytest.raises(TapTreeError):
            template(Leaf(0xC0, b"\x20\x01"), lambda pushed: None)
