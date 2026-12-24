"""
Flow-level coverage for the adversarial PSBT corpus.

`test_psbt_test_suite.py` covers the model layer. These cases cover the vectors
where the *routing* is the finding: a valid transaction that used to crash the
parser, a refusal that must reach the user as a warning rather than the error
screen, a signing refusal, and a PSBT that embit cannot parse at all.
"""
from base import FlowStep, FlowTest

from seedsigner.models.settings import SettingsConstants
from seedsigner.gui.screens.screen import RET_CODE__BACK_BUTTON
from seedsigner.views import psbt_views, scan_views
from seedsigner.views.view import MainMenuView

from psbt_suite_util import load_base64, load_bytes, suite_seed


class TestMaliciousPSBTFlows(FlowTest):

    def setup_method(self):
        super().setup_method()
        # The whole corpus is mainnet.
        self.settings.set_value(SettingsConstants.SETTING__NETWORK, SettingsConstants.MAINNET)
        self.controller.storage.seeds = [suite_seed()]

    def load_psbt(self, name: str):
        """before_run hook: feed a base64 PSBT straight into the ScanView decoder."""
        def _load(view: scan_views.ScanView):
            view.decoder.add_data(load_base64(name))
        return _load

    def load_psbt_as_ur2(self, name: str):
        """
        before_run hook: feed the PSBT the way a real device receives it — as an
        animated UR2 `crypto-psbt`.

        This matters for vectors embit cannot parse. Fed as base64, DecodeQR
        validates during type detection and rejects the QR outright. Fed as UR2,
        the type comes from the UR string, so `is_psbt` is True while
        `get_psbt()` returns None — a different, reachable code path.
        """
        def _load(view: scan_views.ScanView):
            from urtypes.crypto import PSBT as UR_PSBT

            from seedsigner.helpers.ur2.ur import UR
            from seedsigner.helpers.ur2.ur_encoder import UREncoder

            encoder = UREncoder(
                ur=UR("crypto-psbt", UR_PSBT(load_bytes(name)).to_cbor()),
                max_fragment_len=200,
            )
            while not view.decoder.is_complete:
                view.decoder.add_data(encoder.next_part())
        return _load

    def scan_and_select_seed(self, name: str, loader=None):
        """The common prefix: scan a PSBT, then pick the only stored seed."""
        loader = loader or self.load_psbt
        return [
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=loader(name)),
            FlowStep(psbt_views.PSBTSelectSeedView, screen_return_value=0),
        ]

    def test_wrapped_segwit_psbt_is_reviewable(self):
        """
        NORMAL-2_wrapped is a perfectly valid P2SH-P2WPKH transaction whose
        outputs carry a coordinator-supplied redeem_script that is not a multisig
        script. That used to raise ValueError out of PSBTParser._get_policy and
        land the user on the error screen — a false positive on a legitimate
        spend.
        """
        self.run_sequence(
            self.scan_and_select_seed("NORMAL-2_wrapped") + [
                FlowStep(psbt_views.PSBTOverviewView, screen_return_value=0),
                FlowStep(psbt_views.PSBTMathView, screen_return_value=0),
            ]
        )

    def test_mixed_input_types_is_refused_with_a_warning(self):
        """
        Mixed input script types are refused by design. The refusal must reach
        the user as an "Invalid PSBT" warning, not as an unhandled exception.
        """
        self.run_sequence(
            self.scan_and_select_seed("XTRAS.MIXED_INPUT_TYPES") + [
                # The refusal redirects out of the overview before any transaction
                # detail is rendered; PSBTRefusalView draws the screen.
                FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
                FlowStep(psbt_views.PSBTRefusalView, screen_return_value=0),
                FlowStep(MainMenuView),
            ]
        )

    def test_non_sighash_all_psbt_is_refused_at_load(self):
        """
        TX-08.SINGLE asks for a SIGHASH_SINGLE signature. embit would decline to
        produce it anyway, but only after the user has reviewed every screen and
        pressed approve, and then only as a generic signing error. A sighash
        other than ALL is authority the user was never shown, so refuse it up
        front with a reason.
        """
        self.run_sequence(
            self.scan_and_select_seed("TX-08.SINGLE") + [
                # The refusal redirects out of the overview before any transaction
                # detail is rendered; PSBTRefusalView draws the screen.
                FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
                FlowStep(psbt_views.PSBTRefusalView, screen_return_value=0),
                FlowStep(MainMenuView),
            ]
        )

    def test_spliced_change_path_is_refused(self):
        """
        TX-01 splices an extra non-hardened level into the change path
        (m/84h/0h/0h/127/1/0) while the inputs sit under m/84h/0h/0h. The seed
        really does control that address, but no wallet will scan for it.

        There is no honest reason to build this — it exists so a naive
        `path[-2] == 1` check says "your change" while the funds are burned — so
        the transaction is refused rather than relabelled.
        """
        self.run_sequence(
            self.scan_and_select_seed("TX-01") + [
                # The refusal redirects out of the overview before any transaction
                # detail is rendered. Upstream's PSBTUnexpectedChangeDerivationPathView
                # (a PSBTRefusalView) draws the screen, naming the path.
                FlowStep(psbt_views.PSBTOverviewView, is_redirect=True),
                FlowStep(psbt_views.PSBTUnexpectedChangeDerivationPathView, screen_return_value=0),
                FlowStep(MainMenuView),
            ]
        )

    def test_unparseable_psbt_is_rejected_at_scan(self):
        """
        TX-04 carries a pubkey embit cannot parse. Delivered
        as UR2 (how a real scan arrives), `DecodeQR.is_psbt` is True but
        `get_psbt()` returns None. ScanView must refuse it there, rather than
        routing on with `controller.psbt = None` — which PSBTSelectSeedView
        turns into a bare "No transaction currently loaded" exception and the
        generic error screen.
        """
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView,
                     before_run=self.load_psbt_as_ur2("TX-04")),
            FlowStep(MainMenuView),
        ])


    def test_version_confused_psbt_is_refused_at_scan(self):
        """
        ENC-03 hides an attacker's output behind v2 output fields in a v0 psbt.
        embit would take it for our change, so it is refused on the raw bytes, at
        scan, before a seed is even chosen -- with the refusal screen, not the
        generic "could not be read" one.
        """
        def assert_cleared(view):
            assert view.controller.psbt is None

        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=self.load_psbt("ENC-03.v2_keys_hide_change")),
            FlowStep(psbt_views.PSBTRefusalView, screen_return_value=0),
            FlowStep(MainMenuView, before_run=assert_cleared),
        ])

    def test_framing_refusal_embit_cannot_parse_is_explained(self):
        """
        ENC-05 (a v2 psbt that also carries a global unsigned tx) is one embit
        refuses too. Delivered as UR2 it still gets the refusal screen that names
        the problem, rather than the generic "Invalid PSBT" one.
        """
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SCAN),
            FlowStep(scan_views.ScanView, before_run=self.load_psbt_as_ur2("ENC-05.v0_tx_in_v2")),
            FlowStep(psbt_views.PSBTRefusalView, screen_return_value=0),
            FlowStep(MainMenuView),
        ])

    def test_version_confused_psbt_is_refused_from_microsd(self, tmp_path):
        """
        The microSD loader applies the same framing checks as a scan. ENC-09's
        forged previous tx would otherwise pass the txid check against its own
        injected txid and show a 1,000-sat fee for an 800,000-sat one.
        """
        from unittest.mock import patch
        from seedsigner.hardware.microsd import MicroSD
        from seedsigner.views import smartcard_views

        (tmp_path / "psbt").mkdir()
        (tmp_path / "psbt" / "tx.psbt").write_bytes(load_bytes("ENC-09.v2_prevtxid_in_v0"))
        # No stored seeds, so the loader skips its "may expose loaded secrets" warning.
        self.controller.storage.seeds = []

        with patch.object(MicroSD, "get_microsd_dir", staticmethod(lambda: tmp_path)):
            self.run_sequence([
                FlowStep(smartcard_views.ToolsSatochipLoadPsbtView, screen_return_value=0),
                FlowStep(psbt_views.PSBTRefusalView, screen_return_value=0),
                FlowStep(MainMenuView),
            ])
        assert self.controller.psbt is None

    def test_unidentified_multisig_change_is_a_payment_until_identified(self):
        """
        With no global xpubs, genuine multisig change looks exactly like a different
        wallet that shares our key (TX-21.ms_foreign_quorum_no_xpubs). Without the
        descriptor it is shown as a payment, and the user is told a descriptor would
        identify it. Continuing without one reviews it as the full spend it appears to be.
        """
        def assert_unidentified(view):
            assert view.controller.psbt_parser.unidentified_change_outputs == [0]
            assert view.controller.psbt_parser.num_change_outputs == 0

        self.run_sequence(
            self.scan_and_select_seed("TX-21.ms_honest_change_no_xpubs") + [
                FlowStep(psbt_views.PSBTOverviewView, screen_return_value=0),
                FlowStep(psbt_views.PSBTIdentifyChangeView, before_run=assert_unidentified,
                         button_data_selection=psbt_views.PSBTIdentifyChangeView.CONTINUE_AS_PAYMENT),
                FlowStep(psbt_views.PSBTNoChangeWarningView),
            ]
        )

    def test_loading_the_descriptor_identifies_the_change(self):
        """"Load descriptor" goes to the descriptor loader, resuming the psbt flow."""
        from seedsigner.controller import Controller
        from seedsigner.views.seed_views import LoadMultisigWalletDescriptorView

        def assert_resumes(view):
            assert view.controller.resume_main_flow == Controller.FLOW__PSBT

        self.run_sequence(
            self.scan_and_select_seed("TX-21.ms_honest_change_no_xpubs") + [
                FlowStep(psbt_views.PSBTOverviewView, screen_return_value=0),
                FlowStep(psbt_views.PSBTIdentifyChangeView,
                         button_data_selection=psbt_views.PSBTIdentifyChangeView.LOAD_DESCRIPTOR),
                FlowStep(LoadMultisigWalletDescriptorView, before_run=assert_resumes),
            ]
        )

    def test_returning_with_a_descriptor_re_reads_the_psbt(self):
        """
        Once a descriptor is loaded, "Return to transaction" discards the parse that
        couldn't identify the change and restarts review, now with the change shown as
        change. (Starts at MultisigWalletDescriptorView, as after a descriptor scan.)
        """
        from embit.descriptor import Descriptor

        from seedsigner.controller import Controller
        from seedsigner.models.psbt_parser import PSBTParser
        from seedsigner.views.seed_views import MultisigWalletDescriptorView

        from psbt_suite_util import MULTISIG_DESCRIPTOR, SUITE_NETWORK, load_psbt

        seed = self.controller.storage.seeds[0]
        psbt = load_psbt("TX-21.ms_honest_change_no_xpubs")
        self.controller.psbt = psbt
        self.controller.psbt_seed = seed
        self.controller.psbt_parser = PSBTParser(psbt, seed=seed, network=SUITE_NETWORK)
        assert self.controller.psbt_parser.unidentified_change_outputs == [0]
        self.controller.multisig_wallet_descriptor = Descriptor.from_string(MULTISIG_DESCRIPTOR)
        self.controller.resume_main_flow = Controller.FLOW__PSBT
        # On a device the descriptor screen is on the back stack when RETURN skips it.
        from seedsigner.views.view import Destination
        self.controller.back_stack.append(Destination(MultisigWalletDescriptorView))

        def assert_identified(view):
            parser = view.controller.psbt_parser
            assert parser.unidentified_change_outputs == []
            assert parser.num_change_outputs == 1

        self.run_sequence([
            FlowStep(MultisigWalletDescriptorView,
                     button_data_selection=MultisigWalletDescriptorView.RETURN),
            FlowStep(psbt_views.PSBTOverviewView, screen_return_value=0),
            FlowStep(psbt_views.PSBTMathView, before_run=assert_identified),
        ])


    def test_unusual_change_path_has_its_own_warning(self):
        """
        The warning names both paths, comes before everything else after the overview, and
        lets the user continue: a wallet could honestly be built this way.
        """
        from seedsigner.models.psbt_parser import RiskWarning

        def assert_warning(view: psbt_views.PSBTDireRiskWarningView):
            (code, (change_path, other_base_path)), = psbt_views.dire_risk_warnings(self.controller.psbt_parser)
            assert code == RiskWarning.UNUSUAL_CHANGE_PATH
            assert psbt_views.shorten_derivation_path(change_path) == "m/84'/0'/0'/7/1/5"
            assert psbt_views.shorten_derivation_path(other_base_path) == "m/84'/0'/0'"

        self.run_sequence(
            self.scan_and_select_seed("TX-33.dust_licenses_odd_change_path") + [
                FlowStep(psbt_views.PSBTOverviewView, screen_return_value=0),
                FlowStep(psbt_views.PSBTDireRiskWarningView, before_run=assert_warning, button_data_selection=psbt_views.PSBTDireRiskWarningView.CONTINUE),
                FlowStep(psbt_views.PSBTMathView),
            ]
        )


    def test_dire_warnings_are_shown_one_by_one_then_the_rest(self):
        """Wrong network, then the change path, then the ordinary review; BACK skips them all."""
        self.settings.set_value(SettingsConstants.SETTING__NETWORK, SettingsConstants.TESTNET)

        def assert_warning_num(expected):
            def _assert(view: psbt_views.PSBTDireRiskWarningView):
                assert view.warning_num == expected
            return _assert

        self.run_sequence(
            self.scan_and_select_seed("TX-33.dust_licenses_odd_change_path_taproot") + [
                FlowStep(psbt_views.PSBTOverviewView, screen_return_value=0),
                FlowStep(psbt_views.PSBTDireRiskWarningView, before_run=assert_warning_num(0), screen_return_value=0),
                FlowStep(psbt_views.PSBTDireRiskWarningView, before_run=assert_warning_num(1), screen_return_value=0),
                FlowStep(psbt_views.PSBTMathView, screen_return_value=RET_CODE__BACK_BUTTON),
                FlowStep(psbt_views.PSBTOverviewView),
            ]
        )


    def test_dire_warning_goes_back_to_the_overview(self):
        self.run_sequence(
            self.scan_and_select_seed("TX-14.wrong_network_keys") + [
                FlowStep(psbt_views.PSBTOverviewView, screen_return_value=0),
                FlowStep(psbt_views.PSBTDireRiskWarningView, screen_return_value=RET_CODE__BACK_BUTTON),
                FlowStep(psbt_views.PSBTOverviewView),
            ]
        )


    def test_taproot_tree_change_is_verified_and_signs(self):
        """The change screen re-derives the address with the wallet's script tree."""
        self.run_sequence(
            self.scan_and_select_seed("TX-09.taptree_change_control") + [
                FlowStep(psbt_views.PSBTOverviewView, screen_return_value=0),
                FlowStep(psbt_views.PSBTMathView, screen_return_value=0),
                FlowStep(psbt_views.PSBTAddressDetailsView, screen_return_value=0),
                FlowStep(psbt_views.PSBTChangeDetailsView, button_data_selection=psbt_views.PSBTChangeDetailsView.NEXT),
                FlowStep(psbt_views.PSBTFinalizeView, button_data_selection=psbt_views.PSBTFinalizeView.APPROVE_PSBT),
                FlowStep(psbt_views.PSBTSignedQRDisplayView),
                FlowStep(MainMenuView),
            ]
        )


    def test_unverified_taproot_output_is_explained(self):
        """Shown as a payment, and the review says that it may have been meant as change."""
        self.run_sequence(
            self.scan_and_select_seed("TX-09.taptree_attacker_leaf") + [
                FlowStep(psbt_views.PSBTOverviewView, screen_return_value=0),
                FlowStep(psbt_views.PSBTRiskWarningView, screen_return_value=0),
                FlowStep(psbt_views.PSBTNoChangeWarningView, screen_return_value=0),
                FlowStep(psbt_views.PSBTMathView, screen_return_value=0),
                FlowStep(psbt_views.PSBTAddressDetailsView, screen_return_value=0),
                FlowStep(psbt_views.PSBTAddressDetailsView, screen_return_value=0),
                FlowStep(psbt_views.PSBTFinalizeView),
            ]
        )


    def test_timelock_script_input_is_reviewable(self):
        """
        Spending from a P2WSH that isn't multisig to an ordinary P2WSH address used to end
        on the error screen.
        """
        self.run_sequence(
            self.scan_and_select_seed("XTRAS.TIMELOCK_SCRIPT_INPUT") + [
                FlowStep(psbt_views.PSBTOverviewView, screen_return_value=0),
                FlowStep(psbt_views.PSBTNoChangeWarningView),
            ]
        )
