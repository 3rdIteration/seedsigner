"""
Change that the inputs appear to vouch for: unusual base paths, the network the keys
belong to, and taproot change under a script tree. The psbt_faker vectors
(test_psbt_test_suite.py) hold the attacks; these cover the rules around them.
"""
import pytest

from embit import bip32, bip39, compact, hashes, script
from embit.psbt import DerivationPath

from seedsigner.models.psbt_parser import InvalidPSBTError, PSBTParser, RejectCode, RiskWarning
from seedsigner.models.seed import XprvSeed
from seedsigner.models.settings_definition import SettingsConstants
from seedsigner.models.taproot_tree import PSBT_OUT_TAP_TREE, Branch, parse_tap_tree
from seedsigner.views.psbt_views import dire_risk_warnings, shorten_derivation_path

from psbt_suite_util import SUITE_FINGERPRINT, load_psbt, suite_seed

FINGERPRINT = bytes.fromhex(SUITE_FINGERPRINT)
ROOT = suite_seed().get_root()
COSIGNER = bip32.HDKey.from_seed(bip39.mnemonic_to_seed("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"))
COSIGNER_ACCOUNT = "m/86h/0h/0h"


def parse(psbt, network=SettingsConstants.MAINNET, seed=None) -> PSBTParser:
    return PSBTParser(psbt, seed or suite_seed(), network=network)



class TestUnusualChangePath:
    def test_records_both_paths(self):
        parser = parse(load_psbt("TX-33.dust_licenses_odd_change_path"))
        assert parser.unusual_change_paths == [
            (bip32.parse_path("m/84h/0h/0h/7/1/5"), bip32.parse_path("m/84h/0h/0h")),
        ]
        assert parser.change_data[0]["is_unusual_path"] is True
        assert [code for code, _details in dire_risk_warnings(parser)] == [RiskWarning.UNUSUAL_CHANGE_PATH]


    def test_two_hardened_accounts_are_not_unusual(self):
        """An account xpub can't derive its way into another account."""
        parser = parse(load_psbt("TX-33.mixed_base_paths_with_prev_txs"))
        assert RiskWarning.UNUSUAL_CHANGE_PATH not in parser.risk_warnings
        assert "is_unusual_path" not in parser.change_data[0]


    def test_xprv_seed(self):
        psbt = load_psbt("TX-33.dust_licenses_odd_change_path")
        parser = parse(psbt, seed=XprvSeed(ROOT.to_base58()))
        assert RiskWarning.UNUSUAL_CHANGE_PATH in parser.risk_warnings


    @pytest.mark.parametrize("path, account", [
        ("m/84h/0h/0h", "m/84h/0h/0h"),
        ("m/84h/0h/0h/7", "m/84h/0h/0h"),
        ("m/84h/0h/0h/7/8", "m/84h/0h/0h"),
        ("m/7", "m"),
        ("m", "m"),
        ("m/1/2h/3", "m/1/2h"),
    ])
    def test_hardened_account(self, path, account):
        assert list(PSBTParser._hardened_account(bip32.parse_path(path))) == bip32.parse_path(account)


    def test_long_paths_are_shortened(self):
        assert shorten_derivation_path(bip32.parse_path("m/84h/0h/0h/7/1/5")) == "m/84'/0'/0'/7/1/5"
        deep = shorten_derivation_path(bip32.parse_path("m/84h/0h/0h") + [123456789] * 200 + [1, 5])
        assert len(deep) == 28
        assert deep.startswith("m/84'/0'/0'/") and "..." in deep and deep.endswith("/1/5")



class TestNetworkMismatch:
    @pytest.mark.parametrize("network", [SettingsConstants.TESTNET, SettingsConstants.REGTEST])
    def test_testnet_keys_on_a_test_network(self, network):
        assert RiskWarning.NETWORK_MISMATCH not in parse(load_psbt("TX-14.wrong_network_keys"), network).risk_warnings


    @pytest.mark.parametrize("network", [SettingsConstants.TESTNET, SettingsConstants.REGTEST])
    def test_mainnet_keys_on_a_test_network(self, network):
        """The dangerous way round: real coins reviewed as play money."""
        assert RiskWarning.NETWORK_MISMATCH in parse(load_psbt("NORMAL-1_p2wpkh"), network).risk_warnings


    def test_network_comes_before_change_path(self):
        parser = parse(load_psbt("TX-33.dust_licenses_odd_change_path"), SettingsConstants.TESTNET)
        assert [code for code, _details in dire_risk_warnings(parser)] == [
            RiskWarning.NETWORK_MISMATCH, RiskWarning.UNUSUAL_CHANGE_PATH,
        ]



def our_key(path):
    return ROOT.derive(path).get_public_key()


class TapTreeWallet:
    """
    A tr(us/<0;1>/*, {pk(cosigner/<2;3>/*), pkh(us/<4;5>/*)}) wallet: a cosigner's key on
    its own pair of branches, and a second key of ours behind a hash.
    """
    def leaves(self, branch, index):
        cosigner_path = bip32.parse_path(COSIGNER_ACCOUNT) + [branch + 2, index]
        our_leaf_path = bip32.parse_path("m/86h/0h/0h") + [branch + 4, index]
        cosigner_key = COSIGNER.derive(cosigner_path).get_public_key()
        our_leaf_key = our_key(our_leaf_path)
        leaves = [
            b"\x20" + cosigner_key.xonly() + b"\xac",
            b"\x76\xa9\x14" + hashes.hash160(our_leaf_key.xonly()) + b"\x88\xac",
        ]
        return leaves, [(cosigner_key, COSIGNER.my_fingerprint, cosigner_path), (our_leaf_key, FINGERPRINT, our_leaf_path)]


    def describe(self, scope, branch, index):
        internal_path = bip32.parse_path("m/86h/0h/0h") + [branch, index]
        internal = our_key(internal_path)
        leaves, leaf_keys = self.leaves(branch, index)
        raw = b"".join(bytes([1, 0xC0]) + compact.to_bytes(len(leaf)) + leaf for leaf in leaves)
        tree = parse_tap_tree(raw)
        assert isinstance(tree, Branch)
        leaf_hashes = [tree.left.hash, tree.right.hash]
        scope.taproot_bip32_derivations.clear()
        scope.taproot_internal_key = internal
        scope.taproot_bip32_derivations[internal] = ([], DerivationPath(FINGERPRINT, internal_path))
        for (key, fingerprint, path), leaf_hash in zip(leaf_keys, leaf_hashes):
            scope.taproot_bip32_derivations[key] = ([leaf_hash], DerivationPath(fingerprint, path))
        return raw, tree, internal, script.Script(b"\x51\x20" + internal.taproot_tweak(tree.hash).xonly())


    def psbt(self, change=(1, 2)):
        psbt = load_psbt("TX-09.taptree_change_control")
        psbt.xpubs.clear()
        psbt.xpubs[COSIGNER.derive(COSIGNER_ACCOUNT).to_public()] = DerivationPath(COSIGNER.my_fingerprint, bip32.parse_path(COSIGNER_ACCOUNT))

        inp = psbt.inputs[0]
        _raw, tree, internal, inp.witness_utxo.script_pubkey = self.describe(inp, 0, 4)
        inp.taproot_merkle_root = tree.hash
        inp.taproot_scripts.clear()
        for leaf, sibling in ((tree.left, tree.right), (tree.right, tree.left)):
            inp.taproot_scripts[bytes([0xC0]) + internal.xonly() + sibling.hash] = leaf.script + b"\xc0"

        psbt.outputs[0].unknown[PSBT_OUT_TAP_TREE], _tree, _internal, psbt.outputs[0].script_pubkey = self.describe(psbt.outputs[0], *change)
        return psbt



class TestTaprootTreeChange:
    def test_leaf_keys_on_other_branches_and_behind_a_hash(self):
        parser = parse(TapTreeWallet().psbt())
        assert parser.num_change_outputs == 1
        assert parser.change_data[0]["verified_derivation_path"] == bip32.parse_path("m/86h/0h/0h/1/2")
        assert not parser.unverified_taproot_outputs


    def test_signs(self):
        """The input's key path is ours to sign, tree or no tree."""
        psbt = TapTreeWallet().psbt()
        parse(psbt)
        assert psbt.sign_with(ROOT) == 1


    def test_without_the_cosigners_xpub_it_is_a_payment(self):
        """Nothing then says where the cosigner's key in the change came from."""
        psbt = TapTreeWallet().psbt()
        psbt.xpubs.clear()
        parser = parse(psbt)
        assert parser.num_change_outputs == 0
        assert parser.unverified_taproot_outputs == [0]
        assert RiskWarning.UNVERIFIED_TAPROOT_OUTPUT in parser.risk_warnings


    def test_an_input_that_leaves_out_a_leaf_vouches_for_nothing(self):
        psbt = TapTreeWallet().psbt()
        psbt.inputs[0].taproot_scripts.popitem()
        assert parse(psbt).unverified_taproot_outputs == [0]


    def test_without_the_output_tree_it_is_a_payment(self):
        psbt = TapTreeWallet().psbt()
        del psbt.outputs[0].unknown[PSBT_OUT_TAP_TREE]
        assert parse(psbt).unverified_taproot_outputs == [0]


    def test_an_unreadable_tree_is_a_payment(self):
        psbt = TapTreeWallet().psbt()
        psbt.outputs[0].unknown[PSBT_OUT_TAP_TREE] = b"\x01\xc0\x00"
        assert parse(psbt).unverified_taproot_outputs == [0]


    def test_path_rules_still_apply(self):
        """The right tree at an index far past the gap limit is refused like any change."""
        with pytest.raises(InvalidPSBTError) as e:
            parse(TapTreeWallet().psbt(change=(1, 5_000)))
        assert e.value.code == RejectCode.CHANGE_INDEX_TOO_FAR
