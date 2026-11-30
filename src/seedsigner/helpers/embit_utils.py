import embit
import re

from binascii import b2a_base64
from hashlib import sha256

from embit import bip32, compact, ec
from embit.bip32 import HDKey
from embit.descriptor import Descriptor
from embit.networks import NETWORKS
from embit.util import secp256k1


from seedsigner.models.settings_definition import SettingsConstants


"""
    Collection of generic embit-powered util methods.
"""
# TODO: PR these directly into `embit`? Or replace with new/existing methods already in `embit`?


# TODO: Refactor `wallet_type` to conform to our `sig_type` naming convention
def get_standard_derivation_path(network: str = SettingsConstants.MAINNET, wallet_type: str = SettingsConstants.SINGLE_SIG, script_type: str = SettingsConstants.NATIVE_SEGWIT, account: int = 0) -> str:
    if network == SettingsConstants.MAINNET:
        network_path = "0'"
    elif network == SettingsConstants.TESTNET:
        network_path = "1'"
    elif network == SettingsConstants.REGTEST:
        network_path = "1'"
    else:
        raise Exception("Unexpected network")

    if wallet_type == SettingsConstants.SINGLE_SIG:
        if script_type == SettingsConstants.LEGACY_P2PKH:
            return f"m/44'/{network_path}/{account}'"
        elif script_type == SettingsConstants.NESTED_SEGWIT:
            return f"m/49'/{network_path}/{account}'"
        elif script_type == SettingsConstants.NATIVE_SEGWIT:
            return f"m/84'/{network_path}/{account}'"
        elif script_type == SettingsConstants.TAPROOT:
            return f"m/86'/{network_path}/{account}'"
        else:
            raise Exception("Unexpected script type")

    elif wallet_type == SettingsConstants.MULTISIG:
        if script_type == SettingsConstants.LEGACY_P2PKH:
            return f"m/45'" #BIP-45
        elif script_type == SettingsConstants.NESTED_SEGWIT:
            return f"m/48'/{network_path}/{account}'/1'"
        elif script_type == SettingsConstants.NATIVE_SEGWIT:
            return f"m/48'/{network_path}/{account}'/2'"
        elif script_type == SettingsConstants.TAPROOT:
            raise Exception("Taproot multisig not yet supported")
        else:
            raise Exception("Unexpected script type")
    else:
        raise Exception("Unexpected wallet type")    # checks that all inputs are from the same wallet



def is_standard_derivation(derivation_path: str, script_type: str, network: str) -> bool:
    """
    Returns True if the derivation_path matches the standard BIP path for the
    given script_type, network, and any account 0-9.  For example, native segwit
    on mainnet must be m/84'/0'/<account>' for singlesig or
    m/48'/0'/<account>'/2' for multisig.
    """
    for wallet_type in (SettingsConstants.SINGLE_SIG, SettingsConstants.MULTISIG):
        for account in range(10):
            try:
                standard = get_standard_derivation_path(
                    network=network,
                    wallet_type=wallet_type,
                    script_type=script_type,
                    account=account,
                )
                if derivation_path == standard:
                    return True
            except Exception:
                pass
    return False



def get_expanded_search_derivation_paths(network: str = SettingsConstants.MAINNET) -> list:
    """
    Returns a list of derivation paths for expanded address search.
    Includes all standard single sig paths (BIP44/49/84/86) for accounts
    0-9 for BOTH mainnet and testnet coin types, plus non-standard paths
    used by various wallets.

    Both coin types are included because some wallets use cross-network
    derivation paths (e.g. a testnet derivation path to produce a
    mainnet-formatted address).

    NOTE: This function intentionally does NOT consult the user's
    Settings for enabled script types. All standard derivation paths
    are always returned so the expanded search can act as a recovery
    tool regardless of which script types the user has enabled.
    """
    paths = []
    script_types = [
        SettingsConstants.NATIVE_SEGWIT,
        SettingsConstants.NESTED_SEGWIT,
        SettingsConstants.LEGACY_P2PKH,
        SettingsConstants.TAPROOT,
    ]

    # Include both mainnet and testnet coin types to catch cross-network
    # derivation paths. Put the detected network first so its paths are
    # checked before the alternate network.
    networks = [network]
    alt_network = SettingsConstants.TESTNET if network == SettingsConstants.MAINNET else SettingsConstants.MAINNET
    networks.append(alt_network)

    # Standard BIP paths for accounts 0-9
    for net in networks:
        for script_type in script_types:
            for account in range(10):
                path = get_standard_derivation_path(
                    network=net,
                    wallet_type=SettingsConstants.SINGLE_SIG,
                    script_type=script_type,
                    account=account,
                )
                if path not in paths:
                    paths.append(path)

    # Non-standard paths used by various wallets
    paths.append("m/0'/0")  # BRD Wallet
    paths.append("m/0")     # Coldcard Address Explorer Default Legacy

    return paths



def normalize_descriptor_str(descriptor_str: str) -> str:
    """
    Ensure descriptor keys include branch/index wildcards so the Address Explorer
    can derive distinct receive and change addresses for each index.

    Two cases are handled:

    1. Keys already have a receive-only path (``/0/*``): replace with ``/{0,1}/*``
       so change addresses can also be derived.
    2. Keys have an origin but no trailing path at all: append ``/{0,1}/*`` so
       per-index derivation works correctly.

    The function is safe to call on descriptors that are already normalised —
    those are returned unchanged.
    """
    orig = descriptor_str
    try:
        # Case 1: trailing /0/* — replace with /{0,1}/*
        if re.search(r'\[[0-9a-fA-F]+/[0-9/h\']+\].*?/0/\*', descriptor_str):
            p = re.compile(r'(\[[0-9a-fA-F]+/[0-9/h\']+\].*?)(/0/\*)')
            descriptor_str = p.sub(r'\1/{0,1}/*', descriptor_str)
        # Case 2: keys have an origin but no trailing path — append /{0,1}/*
        elif re.search(r'\[[0-9a-fA-F]+/[0-9/h\']+\][a-zA-Z0-9]*(?=[,)])', descriptor_str):
            p = re.compile(r'(\[[0-9a-fA-F]+/[0-9/h\']+\][a-zA-Z0-9]*)([,)])')
            descriptor_str = p.sub(r'\1/{0,1}/*\2', descriptor_str)
    except Exception:
        descriptor_str = orig
    return descriptor_str


def get_single_sig_address(xpub: HDKey, script_type: str = SettingsConstants.NATIVE_SEGWIT, index: int = 0, is_change: bool = False, embit_network: str = "main") -> str:
    if is_change:
        pubkey = xpub.derive([1,index]).key
    else:
        pubkey = xpub.derive([0,index]).key

    if script_type == SettingsConstants.LEGACY_P2PKH:
        return embit.script.p2pkh(pubkey).address(network=NETWORKS[embit_network])

    elif script_type == SettingsConstants.NESTED_SEGWIT:
        return embit.script.p2sh(embit.script.p2wpkh(pubkey)).address(network=NETWORKS[embit_network])

    elif script_type == SettingsConstants.NATIVE_SEGWIT:
        return embit.script.p2wpkh(pubkey).address(network=NETWORKS[embit_network])

    elif script_type == SettingsConstants.TAPROOT:
        return embit.script.p2tr(pubkey).address(network=NETWORKS[embit_network])



def get_multisig_address(descriptor: Descriptor, index: int = 0, is_change: bool = False, embit_network: str = "main"):
    if is_change:
        branch_index = 1
    else:
        branch_index = 0

    # Can derive p2wsh, p2sh-p2wsh, and legacy (non-segwit) p2sh
    if descriptor.is_segwit or descriptor.is_legacy:
        return descriptor.derive(index, branch_index=branch_index).script_pubkey().address(network=NETWORKS[embit_network])

    elif descriptor.is_taproot:
        # TODO: Not yet implemented!
        raise Exception("Taproot verification not yet implemented!")

    raise Exception(f"{descriptor.script_pubkey().script_type()} address verification not yet implemented!")



def get_multisig_policy(descriptor: Descriptor) -> tuple:
    """Extract (threshold, n) from a basic multisig descriptor."""
    if not descriptor.is_basic_multisig:
        raise ValueError(f"Expected a basic multisig descriptor, got: {descriptor.brief_policy}")
    return (str(descriptor.miniscript.args[0]), str(len(descriptor.keys)))



def is_supported_multisig_descriptor(descriptor: Descriptor) -> bool:
    """
    Returns True if the multisig descriptor is sortedmulti() and every key ends in
    "/{0,1}/*".

    BIP-44 sets the receive branch to 0 and the change branch to 1. Any other ending
    diverges from the BIP, would complicate change verification, and can even enable
    attacks, so we refuse it here.

    The "/*" ending makes the key ranged, so it derives a new key for each address. Ranged
    keys are required per BIP-388.

    sortedmulti() sorts the keys at each address and is the widely accepted convention.
    But descriptors technically allow for being defined with "multi()" instead. We reject
    multi() descriptors because a malicious coordinator could intentionally swap
    sortedmulti() for multi() (or vice versa), which could compromise our verification of
    change outputs. Wallets from before the sortedmulti() keyword existed generally
    followed BIP-67, so their descriptors would be written with sortedmulti() today;
    disallowing multi() should have minimal real-world impact.
    """
    # Must be a sortedmulti() descriptor
    if not descriptor.is_sorted:
        return False

    for key in descriptor.keys:
        # Must have ranged keys
        if not key.is_wildcard:
            return False

        # Must limit branches to 0 or 1.
        # Note: embit stores "/{0,1}/*" as [[0, 1], None] where `None` represents the
        # wildcard.
        if key.allowed_derivation.indexes != [[0, 1], None]:
            return False

    return True



def get_embit_network_name(settings_name):
    """ Convert SeedSigner SettingsConstants for `network` to embit's NETWORK key """
    lookup = {
        SettingsConstants.MAINNET: "main",
        SettingsConstants.TESTNET: "test",
        SettingsConstants.REGTEST: "regtest",
    }
    return lookup.get(settings_name)



def parse_derivation_path(derivation_path: str) -> dict:
    """
    Parses a derivation path into its related SettingsConstants equivalents.

    Primarily only supports single sig derivation paths.

    May return None for fields it cannot parse.
    """
    # Support either m/44'/... or m/44h/... style
    derivation_path = derivation_path.replace("'", "h")

    sections = derivation_path.split("/")

    # The path can come verbatim from an untrusted signmessage QR. A path too short
    # to name a purpose and coin type, or a multisig (48h) one -- this helper is
    # only meant for single sig -- is reported as an unclean match, which callers
    # already turn into "not supported", rather than raised as a System Error.
    if len(sections) < 3 or sections[1] == "48h":
        return dict(
            script_type=None, network=None, is_change=None, index=None,
            wallet_derivation_path=None, clean_match=False,
        )

    lookups = {
        "script_types": {
            "44h": SettingsConstants.LEGACY_P2PKH,
            "49h": SettingsConstants.NESTED_SEGWIT,
            "84h": SettingsConstants.NATIVE_SEGWIT,
            "86h": SettingsConstants.TAPROOT,
        },
        "networks": {
            "0h": SettingsConstants.MAINNET,
            "1h": [SettingsConstants.TESTNET, SettingsConstants.REGTEST],
        }
    }

    details = dict()
    details["script_type"] = lookups["script_types"].get(sections[1])
    if not details["script_type"]:
        details["script_type"] = SettingsConstants.CUSTOM_DERIVATION
    details["network"] = lookups["networks"].get(sections[2])

    # Check if there's a standard change path
    if sections[-2] in ["0", "1"]:
        details["is_change"] = sections[-2] == "1"
    else:
        details["is_change"] = None

    # Check if there's a standard address index (ASCII digits only;
    # .isdigit() would also match non-ASCII Unicode digits).
    if sections[-1].isascii() and sections[-1].isdigit():
        details["index"] = int(sections[-1])
    else:
        details["index"] = None

    if details["is_change"] is not None and details["index"] is not None:
        # standard change and addr index; safe to truncate to the wallet level
        details["wallet_derivation_path"] = "/".join(sections[:-2])
    else:
        details["wallet_derivation_path"] = None

    details["clean_match"] = True
    for k, v in details.items():
        if v is None:
            # At least one field couldn't be parsed
            details["clean_match"] = False
            break

    return details



def sign_message(root: HDKey, derivation: str, msg: bytes, compressed: bool = True) -> bytes:
    """
        from: https://github.com/cryptoadvance/specter-diy/blob/b58a819ef09b2bca880a82c7e122618944355118/src/apps/signmessage/signmessage.py

        Sign a Bitcoin message using a BIP-32 root key and derivation path.
        Use seed.get_root(network) to obtain the root key — never
        bip32.HDKey.from_seed(seed.seed_bytes) directly (see AGENTS.md).
    """
    msghash = sha256(
        sha256(
            b"\x18Bitcoin Signed Message:\n" + compact.to_bytes(len(msg)) + msg
        ).digest()
    ).digest()

    prv = root.derive(derivation).key
    sig = secp256k1.ecdsa_sign_recoverable(msghash, prv._secret)
    flag = sig[64]
    sig = ec.Signature(sig[:64])
    c = 4 if compressed else 0
    flag = bytes([27 + flag + c])
    ser = flag + secp256k1.ecdsa_signature_serialize_compact(sig._sig)
    return b2a_base64(ser).strip().decode()


def get_xpub(seed_bytes, derivation_path: str, embit_network: str = "main") -> HDKey:
    root = bip32.HDKey.from_seed(seed_bytes, version=NETWORKS[embit_network]["xprv"])
    xprv = root.derive(derivation_path)
    xpub = xprv.to_public()
    return xpub
