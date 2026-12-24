from gettext import gettext as _
from seedsigner.helpers.l10n import mark_for_translation as _mft

from binascii import hexlify
from dataclasses import dataclass

from embit import bip32
import logging
import time

from seedsigner.models.psbt_parser import InvalidPSBTError, PSBTParser, RejectCode, RiskWarning
from seedsigner.models.settings import SettingsConstants
from seedsigner.gui.components import FontAwesomeIconConstants, GUIConstants, SeedSignerIconConstants
from seedsigner.gui.screens.screen import (
    RET_CODE__BACK_BUTTON,
    ButtonListScreen,
    ButtonOption,
    WarningScreen,
    DireWarningScreen,
    QRDisplayScreen,
    LargeIconStatusScreen,
)
from seedsigner.views.view import BackStackView, MainMenuView, NotYetImplementedView, View, Destination
from seedsigner.hardware.microsd import MicroSD

logger = logging.getLogger(__name__)



class PSBTSelectSeedView(View):
    SCAN_SEED = ButtonOption("Scan a seed", SeedSignerIconConstants.QRCODE)
    SATOCHIP = ButtonOption("Use Satochip card", SeedSignerIconConstants.FINGERPRINT)
    KEYCARD = ButtonOption("Use Keycard", SeedSignerIconConstants.FINGERPRINT)
    TYPE_12WORD = ButtonOption("Enter 12-word seed", FontAwesomeIconConstants.KEYBOARD, return_data=12)
    TYPE_15WORD = ButtonOption("Enter 15-word seed", FontAwesomeIconConstants.KEYBOARD, return_data=15)
    TYPE_18WORD = ButtonOption("Enter 18-word seed", FontAwesomeIconConstants.KEYBOARD, return_data=18)
    TYPE_21WORD = ButtonOption("Enter 21-word seed", FontAwesomeIconConstants.KEYBOARD, return_data=21)
    TYPE_24WORD = ButtonOption("Enter 24-word seed", FontAwesomeIconConstants.KEYBOARD, return_data=24)
    TYPE_ELECTRUM = ButtonOption("Enter Electrum seed", FontAwesomeIconConstants.KEYBOARD)
    TYPE_WIF = ButtonOption("Enter WIF", FontAwesomeIconConstants.KEYBOARD)
    SCAN_WIF = ButtonOption("Scan WIF", SeedSignerIconConstants.QRCODE)
    TYPE_BIP38 = ButtonOption("Enter BIP38", FontAwesomeIconConstants.KEYBOARD)
    SCAN_BIP38 = ButtonOption("Scan BIP38", SeedSignerIconConstants.QRCODE)


    def run(self):
        from seedsigner.controller import Controller

        def ensure_microsd_seed_warning() -> bool:
            if not getattr(self.controller, "psbt_from_microsd", False):
                return True
            if getattr(self.controller, "psbt_microsd_seed_warning_shown", False):
                return True
            ret = self.run_screen(
                WarningScreen,
                title="WARNING",
                status_headline=None,
                text="These tools load data from the microSD card and may expose loaded secrets.",
                show_back_button=True,
                button_data=[ButtonOption("Continue")],
            )
            if ret == RET_CODE__BACK_BUTTON:
                return False
            self.controller.psbt_microsd_seed_warning_shown = True
            return True

        # Note: we can't just autoroute to the PSBT Overview because we might have a
        # multisig where we want to sign with more than one key on this device.
        if not self.controller.psbt:
            # Shouldn't be able to get here
            raise Exception("No transaction currently loaded")

        if self.controller.psbt_seed:
             from seedsigner.models.wif import WIFKey

             if isinstance(self.controller.psbt_seed, WIFKey):
                 # A raw key has no BIP32 tree to fingerprint, and the psbt an Electrum
                 # watch-only single-address wallet exports has no derivation fields at
                 # all -- so the fingerprint check below always said "no" and quietly
                 # dropped a key that signs the transaction fine.
                 if PSBTParser.wif_can_sign_any_input(psbt=self.controller.psbt, wif_key=self.controller.psbt_seed):
                     return Destination(PSBTOverviewView)
             elif PSBTParser.has_matching_input_fingerprint(psbt=self.controller.psbt, seed=self.controller.psbt_seed, network=self.settings.get_value(SettingsConstants.SETTING__NETWORK)):
                 # skip the seed prompt if a seed was previously selected and has matching input fingerprint
                 return Destination(PSBTOverviewView)

        seeds = self.controller.storage.seeds
        button_data = []
        for seed in seeds:
            button_str = seed.get_fingerprint(self.settings.get_value(SettingsConstants.SETTING__NETWORK))
            if not PSBTParser.has_matching_input_fingerprint(psbt=self.controller.psbt, seed=seed, network=self.settings.get_value(SettingsConstants.SETTING__NETWORK)):
                # Doesn't look like this seed can sign the current PSBT
                # TRANSLATOR_NOTE: Inserts fingerprint w/"?" to indicate that this seed can't sign the current PSBT
                button_str = _("{} (?)").format(button_str)

            button_data.append(ButtonOption(button_str, SeedSignerIconConstants.FINGERPRINT))

        if (
            self.settings.get_value(SettingsConstants.SETTING__SATOCHIP_SUPPORT)
            == SettingsConstants.OPTION__ENABLED
        ):
            button_data.append(self.SATOCHIP)
        if (
            self.settings.get_value(SettingsConstants.SETTING__KEYCARD_SUPPORT)
            == SettingsConstants.OPTION__ENABLED
        ):
            button_data.append(self.KEYCARD)
        button_data.append(self.SCAN_SEED)
        if self.settings.get_value(SettingsConstants.SETTING__WIF_KEYS) == SettingsConstants.OPTION__ENABLED:
            button_data.append(self.SCAN_WIF)
        if self.settings.get_value(SettingsConstants.SETTING__BIP38_KEYS) == SettingsConstants.OPTION__ENABLED:
            button_data.append(self.SCAN_BIP38)
        seed_lengths = self.settings.get_value(SettingsConstants.SETTING__SEED_WORD_LENGTHS)
        options = {
            12: self.TYPE_12WORD,
            15: self.TYPE_15WORD,
            18: self.TYPE_18WORD,
            21: self.TYPE_21WORD,
            24: self.TYPE_24WORD,
        }
        for l in seed_lengths:
            button_data.append(options[l])
        if self.settings.get_value(SettingsConstants.SETTING__ELECTRUM_SEEDS) == SettingsConstants.OPTION__ENABLED:
            button_data.append(self.TYPE_ELECTRUM)
        if self.settings.get_value(SettingsConstants.SETTING__WIF_KEYS) == SettingsConstants.OPTION__ENABLED:
            button_data.append(self.TYPE_WIF)
        if self.settings.get_value(SettingsConstants.SETTING__BIP38_KEYS) == SettingsConstants.OPTION__ENABLED:
            button_data.append(self.TYPE_BIP38)

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Select Signer"),
            is_button_text_centered=False,
            button_data=button_data
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            if getattr(self.controller, "psbt_from_microsd", False):
                self.controller.psbt_from_microsd = False
                self.controller.psbt_microsd_save_path = None
                self.controller.psbt_microsd_seed_warning_shown = False
            return Destination(BackStackView)

        if len(seeds) > 0 and selected_menu_num < len(seeds):
            # User selected one of the n seeds
            if not ensure_microsd_seed_warning():
                return Destination(PSBTSelectSeedView)
            self.controller.psbt_seed = seeds[selected_menu_num]
            return Destination(PSBTOverviewView)

        # The remaining flows are a sub-flow; resume PSBT flow once the seed is loaded.
        self.controller.resume_main_flow = Controller.FLOW__PSBT

        if button_data[selected_menu_num] == self.SCAN_SEED:
            if not ensure_microsd_seed_warning():
                return Destination(PSBTSelectSeedView)
            from seedsigner.views.scan_views import ScanSeedQRView
            return Destination(ScanSeedQRView)

        elif button_data[selected_menu_num] == self.SCAN_WIF:
            if not ensure_microsd_seed_warning():
                return Destination(PSBTSelectSeedView)
            from seedsigner.views.scan_views import ScanWIFQRView
            return Destination(ScanWIFQRView)

        elif button_data[selected_menu_num] == self.SCAN_BIP38:
            if not ensure_microsd_seed_warning():
                return Destination(PSBTSelectSeedView)
            from seedsigner.views.scan_views import ScanBIP38QRView
            return Destination(ScanBIP38QRView)

        elif button_data[selected_menu_num] in [self.SATOCHIP, self.KEYCARD]:
            from seedsigner.helpers import seedkeeper_utils
            from embit.bip32 import HDKey

            card_choice = button_data[selected_menu_num]
            if card_choice == self.KEYCARD:
                backend_preference = "keycard"
                card_label = "Keycard"
                self.controller.smartcard_backend_preference = "keycard"
            else:
                backend_preference = "pysatochip"
                card_label = "Satochip"
                self.controller.smartcard_backend_preference = "pysatochip"

            init_kwargs = {"init_card_filter": ["satochip"]}
            if backend_preference is not None:
                init_kwargs["backend_preference"] = backend_preference
            connector = seedkeeper_utils.init_satochip(self, **init_kwargs)
            if not connector:
                return Destination(PSBTSelectSeedView, clear_history=True)

            # A card with 2FA enabled cannot sign from SeedSigner (no phone-app code flow).
            if seedkeeper_utils.satochip_2fa_blocks_signing(self, connector):
                return Destination(PSBTSelectSeedView, clear_history=True)

            psbt = self.controller.psbt
            is_multisig_psbt = False
            try:
                if psbt and psbt.inputs:
                    first_input = psbt.inputs[0]
                    if first_input.witness_utxo:
                        script_pubkey = first_input.witness_utxo.script_pubkey
                    elif first_input.non_witness_utxo:
                        script_pubkey = first_input.script_pubkey
                    else:
                        script_pubkey = None

                    if script_pubkey is not None:
                        policy = PSBTParser._get_policy(first_input, script_pubkey, psbt.xpubs, None)
                        is_multisig_psbt = isinstance(policy, dict) and "m" in policy
            except Exception as exc:
                logger.debug("Unable to determine PSBT policy", exc_info=exc)

            if is_multisig_psbt:
                try:
                    parser = seedless_multisig_parser(self.controller, self.settings)
                except InvalidPSBTError as e:
                    # A deliberate refusal: the same screens as seed signing.
                    logger.info("Refusing psbt from %s: %s (%s)", card_label, e, e.code)
                    return refusal_destination(e)
                except Exception as e:
                    logger.exception("Failed to parse PSBT with %s data", card_label)
                    self.run_screen(
                        WarningScreen,
                        title="Failed",
                        status_headline=None,
                        text=str(e),
                    )
                    return Destination(PSBTSelectSeedView, clear_history=True)

                self.controller.psbt_parser = parser
                self.controller.psbt_seed = None
                self.controller.psbt_sign_with_satochip = True
                return Destination(PSBTOverviewView)

            network = self.settings.get_value(SettingsConstants.SETTING__NETWORK)
            is_mainnet = network == SettingsConstants.MAINNET
            first_der = next(iter(self.controller.psbt.inputs[0].bip32_derivations.values())).derivation
            account_path = []
            HARDENED_INDEX = 0x80000000
            for idx in first_der:
                if idx & HARDENED_INDEX:
                    account_path.append(idx)
                else:
                    break

            account_path_str = "m"
            for i in account_path:
                hardened = bool(i & HARDENED_INDEX)
                index = i & 0x7FFFFFFF
                suffix = "'" if hardened else ""
                account_path_str += f"/{index}{suffix}"

            purpose = account_path[0] & 0x7FFFFFFF if account_path else 0
            xtype = {
                44: "standard",
                49: "p2wpkh-p2sh",
                84: "p2wpkh",
                48: "p2wsh-p2sh" if len(account_path) > 3 and (account_path[3] & 0x7FFFFFFF) == 1 else "p2wsh",
            }.get(purpose, "standard")

            from seedsigner.gui.screens.screen import LoadingScreenThread
            loading = LoadingScreenThread(text=_("Parsing PSBT..."))
            loading.start()
            loading_stopped = False
            try:
                try:
                    account_xpub = connector.card_bip32_get_xpub(account_path_str, xtype, is_mainnet)
                    master_xpub = connector.card_bip32_get_xpub("", xtype, is_mainnet)
                except Exception as e:
                    logger.exception("Failed to export xpub from %s card", card_label)
                    loading.stop()
                    loading_stopped = True
                    self.run_screen(
                        WarningScreen,
                        title="Failed",
                        status_headline=None,
                        text=str(e),
                    )
                    return Destination(PSBTSelectSeedView, clear_history=True)

                root_key = HDKey.from_base58(account_xpub)
                master_fp = HDKey.from_base58(master_xpub).my_fingerprint

                try:
                    self.controller.psbt_parser = PSBTParser(
                        self.controller.psbt,
                        seed=None,
                        root=root_key,
                        root_path=account_path,
                        master_fingerprint=master_fp,
                        network=network,
                    )
                except InvalidPSBTError as e:
                    # A deliberate refusal. Card signing gets the same screens as
                    # seed signing -- see REJECT_PRESENTATION.
                    logger.info("Refusing psbt from %s: %s (%s)", card_label, e, e.code)
                    self.controller.psbt_parser = None
                    self.controller.psbt_sign_with_satochip = False
                    loading.stop()
                    loading_stopped = True
                    return refusal_destination(e)
                except Exception as e:
                    logger.exception("Failed to parse PSBT with %s data", card_label)
                    loading.stop()
                    loading_stopped = True
                    self.run_screen(
                        WarningScreen,
                        title="Failed",
                        status_headline=None,
                        text=str(e),
                    )
                    return Destination(PSBTSelectSeedView, clear_history=True)

                card_fingerprints = {hexlify(master_fp).decode()}
                try:
                    card_fingerprints.add(hexlify(root_key.child(0).fingerprint).decode())
                except Exception:
                    pass

                psbt_fingerprints = set(PSBTParser.get_input_fingerprints(self.controller.psbt))
                if not card_fingerprints.intersection(psbt_fingerprints):
                    logger.warning(
                        "%s fingerprint mismatch: card %s vs psbt %s",
                        card_label,
                        sorted(card_fingerprints),
                        sorted(psbt_fingerprints),
                    )
                    self.controller.psbt_parser = None
                    self.controller.psbt_sign_with_satochip = False
                    loading.stop()
                    loading_stopped = True
                    self.run_screen(
                        WarningScreen,
                        title=_("Fingerprint mismatch"),
                        status_icon_name=SeedSignerIconConstants.WARNING,
                        status_headline=_("Card cannot sign PSBT"),
                        text=_(
                            "Card fingerprint ({}) not in PSBT signers."
                        ).format(sorted(card_fingerprints)[0]),
                    )
                    return Destination(PSBTSelectSeedView, clear_history=True)
            finally:
                if not loading_stopped:
                    loading.stop()

            self.controller.psbt_seed = None
            self.controller.psbt_sign_with_satochip = True
            return Destination(PSBTOverviewView)

        elif button_data[selected_menu_num] in [self.TYPE_12WORD, self.TYPE_15WORD, self.TYPE_18WORD, self.TYPE_21WORD, self.TYPE_24WORD]:
            if not ensure_microsd_seed_warning():
                return Destination(PSBTSelectSeedView)
            from seedsigner.views.seed_views import SeedMnemonicEntryView
            self.controller.storage.init_pending_mnemonic(num_words=button_data[selected_menu_num].return_data)
            return Destination(SeedMnemonicEntryView)

        elif button_data[selected_menu_num] == self.TYPE_ELECTRUM:
            if not ensure_microsd_seed_warning():
                return Destination(PSBTSelectSeedView)
            from seedsigner.views.seed_views import SeedElectrumMnemonicStartView
            return Destination(SeedElectrumMnemonicStartView)

        elif button_data[selected_menu_num] == self.TYPE_WIF:
            if not ensure_microsd_seed_warning():
                return Destination(PSBTSelectSeedView)
            return Destination(PSBTWIFEntryView)

        elif button_data[selected_menu_num] == self.TYPE_BIP38:
            if not ensure_microsd_seed_warning():
                return Destination(PSBTSelectSeedView)
            return Destination(PSBTBIP38EntryView)



class PSBTWIFEntryView(View):
    def run(self):
        from seedsigner.gui.screens import seed_screens

        ret = self.run_screen(
            seed_screens.SeedAddPassphraseScreen,
            title=_("Private Key (WIF)"),
            passphrase="",
        )

        if "is_back_button" in ret:
            return Destination(BackStackView)

        wif = ret["passphrase"]
        from seedsigner.models.wif import WIFKey
        from seedsigner.models.seed import InvalidSeedException

        try:
            key = WIFKey(wif)
        except InvalidSeedException:
            self.run_screen(
                DireWarningScreen,
                status_headline=_("Invalid WIF!"),
                text=_("Not a valid WIF-encoded private key."),
                button_data=[ButtonOption("OK")],
                show_back_button=False,
            )
            return Destination(PSBTSelectSeedView)

        self.controller.psbt_seed = key
        return Destination(PSBTOverviewView)


class PSBTBIP38EntryView(View):
    def run(self):
        from seedsigner.gui.screens import seed_screens

        ret = self.run_screen(
            seed_screens.SeedAddPassphraseScreen,
            title=_("BIP38 Key"),
            passphrase="",
        )

        if "is_back_button" in ret:
            return Destination(BackStackView)

        bip38 = ret["passphrase"]
        return Destination(PSBTBIP38PassphraseView, view_args=dict(encrypted=bip38))


class PSBTBIP38PassphraseView(View):
    def __init__(self, encrypted: str):
        super().__init__()
        self.encrypted = encrypted

    def run(self):
        from seedsigner.gui.screens import seed_screens
        from seedsigner.models.bip38 import BIP38Key
        from seedsigner.models.seed import InvalidSeedException

        ret = self.run_screen(
            seed_screens.SeedAddPassphraseScreen,
            title=_("BIP38 Passphrase"),
            passphrase="",
        )

        if "is_back_button" in ret:
            return Destination(BackStackView)

        passphrase = ret["passphrase"]
        try:
            key = BIP38Key(self.encrypted).decrypt(passphrase, self.settings.get_value(SettingsConstants.SETTING__NETWORK))
        except InvalidSeedException:
            self.run_screen(
                DireWarningScreen,
                status_headline=_("Invalid BIP38!"),
                text=_("Could not decrypt BIP38 key."),
                button_data=[ButtonOption("OK")],
                show_back_button=False,
            )
            return Destination(PSBTSelectSeedView)

        self.controller.psbt_seed = key
        return Destination(PSBTOverviewView)

@dataclass
class RejectPresentation:
    """
    How one RejectCode is shown to the user, and where the flow goes afterwards.

    Every refusal used to render as the same generic "Invalid PSBT" warning carrying
    the parser's technical message. That is still the default -- `screen` is None and
    the parser's message is the body -- but a code that deserves its own severity,
    headline, or exit route gets an entry here instead of a special case in the flow.

    * screen / title / headline / text / icon / color / button: what is drawn. `text`
      of None means "use the parser's own message", which is right where the message
      names a specific offending value and wrong where fixed prose reads better.
    * tip: appended to the message, for refusals the user can actually act on.
    * clear_psbt: whether the psbt itself is discarded. False only for
      SEED_CANNOT_SIGN, which is a seed/psbt mismatch rather than a bad psbt.
    * clear_history: whether the redirect INTO this screen wipes the back stack, so
      BACK cannot walk into a half-parsed psbt. False only where the user is meant to
      step back into the flow they came from.
    * destination_name: which View to land on once the screen is dismissed. Named as a
      string because the table sits above the Views it points at.
    """
    screen: type = None
    title: str = "Invalid PSBT"
    headline: str = None
    text: str = None
    icon: str = None
    color: str = None
    button_label: str = "Done"
    tip: str = None
    clear_psbt: bool = True
    clear_history: bool = True
    destination_name: str = "MainMenuView"


# Keyed by RejectCode. Anything absent renders with RejectPresentation() defaults, so
# adding a code to the parser never leaves the flow without a screen.
#
# Budget: the warning screen's text box fits five lines at the body font, and TextArea
# renders past the bottom edge rather than raising, so an overlong message silently
# draws over the button. Message + tip must stay within that for the longest realistic
# values AND a verbose translation. tests/test_psbt_refusal_screens.py pins this.
REJECT_PRESENTATION = {
    # TRANSLATOR_NOTE: Points the user at the setting that controls this check
    RejectCode.CHANGE_INDEX_TOO_FAR: RejectPresentation(tip=_mft("See Change Gap Limit in Settings.")),

    RejectCode.FORGED_OUTPUT_OWNERSHIP: RejectPresentation(
        screen=DireWarningScreen,
        # TRANSLATOR_NOTE: Title of the screen shown when a psbt lies about owning an output
        title=_mft("Suspicious Transaction"),
        headline=_mft("Likely an Attack!"),
        text=_mft("The transaction's change/self-transfer outputs are not going back to your wallet."),
        button_label=_mft("Discard transaction"),
    ),

    # Both are ownership claims that could not all be honest at once: several of
    # this seed's keys on a single-key output, or the same seed named as both an
    # ecdsa and a taproot key. Same threat as a forged output.
    RejectCode.SURPLUS_DERIVATIONS: RejectPresentation(
        screen=DireWarningScreen,
        title=_mft("Suspicious Transaction"),
        headline=_mft("Likely an Attack!"),
        # TRANSLATOR_NOTE: A psbt's claims about which keys belong to this seed contradict each other
        text=_mft("This transaction makes contradictory claims about which keys are yours."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.MIXED_DERIVATION_MAPS: RejectPresentation(
        screen=DireWarningScreen,
        title=_mft("Suspicious Transaction"),
        headline=_mft("Likely an Attack!"),
        text=_mft("This transaction makes contradictory claims about which keys are yours."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.MISLABELED_OUTPUT_OWNERSHIP: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        # TRANSLATOR_NOTE: A psbt labels an output that really pays this seed as another wallet's
        text=_mft("An output that pays this seed is labelled as another wallet's. The transaction misdescribes itself."),
        button_label=_mft("Discard transaction"),
    ),

    # The psbt describes its transaction twice, in fields meant for different
    # psbt versions. No honest encoder does this, and the two copies can
    # disagree about where the money goes, so it is treated as an attack.
    RejectCode.WRONG_VERSION_FIELD: RejectPresentation(
        screen=DireWarningScreen,
        title=_mft("Suspicious Transaction"),
        headline=_mft("Likely an Attack!"),
        # TRANSLATOR_NOTE: A psbt carries fields that belong to a different psbt format version
        text=_mft("This transaction describes itself twice, and the two versions may not match."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.MALFORMED_ENCODING: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        # TRANSLATOR_NOTE: The psbt's binary encoding breaks the format rules (e.g. a duplicated field)
        text=_mft("This transaction is encoded in a way that other software could read differently."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.INCONSISTENT_FINGERPRINTS: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        # TRANSLATOR_NOTE: Two records in the psbt disagree about which wallet a key comes from
        text=_mft("This transaction's records disagree about which wallet a key comes from."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.FORGED_INPUT_OWNERSHIP: RejectPresentation(
        screen=WarningScreen,
        # TRANSLATOR_NOTE: Title of the screen shown when a psbt misstates who owns an input
        title=_mft("Transaction Problem"),
        text=_mft("This transaction incorrectly claims that its input(s) belong to this seed."),
        button_label=_mft("Discard transaction"),
    ),

    # The declared input amounts are unproven or false: a previous tx that doesn't hash
    # to the txid it claims, a witness_utxo that contradicts it, or a legacy input with
    # only a witness_utxo, whose amount no legacy signature commits to. Any of them lets
    # the coordinator show whatever fee it likes. Upstream's
    # PSBTInputAmountVerificationFailedView.
    RejectCode.UTXO_MISMATCH: RejectPresentation(
        screen=DireWarningScreen,
        title=_mft("Suspicious Transaction"),
        headline=_mft("Likely an Attack!"),
        text=_mft("This transaction's input amounts cannot be verified, so its fee cannot be trusted."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.INVALID_WITNESS_UTXO: RejectPresentation(
        screen=DireWarningScreen,
        title=_mft("Suspicious Transaction"),
        headline=_mft("Likely an Attack!"),
        text=_mft("This transaction's input amounts cannot be verified, so its fee cannot be trusted."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.SCRIPT_HASH_MISMATCH: RejectPresentation(
        screen=DireWarningScreen,
        title=_mft("Suspicious Transaction"),
        headline=_mft("Likely an Attack!"),
        # TRANSLATOR_NOTE: The transaction/psbt contains a deception that we consider an attack.
        text=_mft("This transaction supplied the wrong script for one of its inputs."),
        button_label=_mft("Discard transaction"),
    ),

    # The rest are malformed psbts rather than proven deceptions: refused, but only at
    # the "Warning" level.
    RejectCode.MISSING_UTXO: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        # TRANSLATOR_NOTE: The transaction/psbt has an error but does not seem to be malicious.
        text=_mft("This transaction is missing required data for one of its inputs."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.MISSING_INPUT_SCRIPT: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        # TRANSLATOR_NOTE: The transaction/psbt has an error but does not seem to be malicious.
        text=_mft("This transaction left out a script that one of its inputs needs."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.EXTRANEOUS_REDEEM_SCRIPT: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        # TRANSLATOR_NOTE: The transaction/psbt has an error but does not seem to be malicious.
        text=_mft("This transaction supplied an extra script for one of its inputs."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.EXTRANEOUS_WITNESS_SCRIPT: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        text=_mft("This transaction supplied an extra script for one of its inputs."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.NEGATIVE_FEE: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        # TRANSLATOR_NOTE: The transaction's outputs spend more than its inputs hold, which is impossible.
        text=_mft("This transaction's outputs send more than its inputs provide."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.MALFORMED_OP_RETURN: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        # TRANSLATOR_NOTE: The transaction/psbt has an error but does not seem to be malicious.
        text=_mft("This transaction's OP_RETURN data is malformed."),
        button_label=_mft("Discard transaction"),
    ),

    # A genuine key of this seed's attached to an input whose script doesn't use it.
    # Upstream's PSBTInputOwnershipContradictionView.
    RejectCode.INPUT_OWNERSHIP_CONTRADICTION: RejectPresentation(
        screen=DireWarningScreen,
        title=_mft("Suspicious Transaction"),
        headline=_mft("Likely an Attack!"),
        # TRANSLATOR_NOTE: The transaction/psbt contains a deception that we consider an attack.
        text=_mft("This transaction misrepresents which keys own an input."),
        button_label=_mft("Discard transaction"),
    ),

    # Change (or a payment to one of this seed's keys) at a path no wallet scans.
    # Upstream treats it as an attack; PSBTUnexpectedChangeDerivationPathView shows the
    # path, in upstream's wording, when the parser supplies it.
    RejectCode.UNREACHABLE_CHANGE_PATH: RejectPresentation(
        screen=DireWarningScreen,
        title=_mft("Suspicious Transaction"),
        headline=_mft("Unsafe Derivation Path"),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.UNSUPPORTED_DERIVATION_PATH: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        # TRANSLATOR_NOTE: The transaction/psbt has an error but does not seem to be malicious.
        text=_mft("This transaction uses a key of yours that this device will not sign with."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.UNSUPPORTED_SCRIPT_PATH: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Not Yet Implemented"),
        text=_mft("This transaction needs a taproot script path signature."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.UNVERIFIABLE_MIXED_INPUT_PATHS: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        # TRANSLATOR_NOTE: This transaction includes inputs from multiple wallets (accounts) controlled by this seed. This can be allowed for some script types, but not this one.
        text=_mft("Inputs from multiple wallets: cannot complete verification for this script type."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.UNSORTED_MULTISIG_KEYS: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Transaction Problem"),
        text=_mft("This transaction has an output whose keys are not properly sorted. BIP-67 compliance is required."),
        button_label=_mft("Discard transaction"),
    ),

    # The three descriptor codes are normally raised by VerifyMultisigWalletDescriptorView,
    # which routes them itself. These entries cover a descriptor that reaches the parser
    # another way (one already loaded when the psbt arrives).
    RejectCode.UNSUPPORTED_MULTISIG_DESCRIPTOR: RejectPresentation(
        screen=WarningScreen,
        title=_mft("Caution"),
        headline=_mft("Unsupported Descriptor"),
        text=_mft("This device can't verify addresses with this descriptor."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.INPUT_DESCRIPTOR_MISMATCH: RejectPresentation(
        screen=DireWarningScreen,
        title=_mft("Wrong Descriptor"),
        headline=_mft("Descriptor Mismatch"),
        text=_mft("This descriptor is not for the wallet this transaction spends from."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.CHANGE_DESCRIPTOR_MISMATCH: RejectPresentation(
        screen=DireWarningScreen,
        title=_mft("Suspicious Transaction"),
        headline=_mft("Address Verification Failed"),
        text=_mft("The descriptor matches the transaction's inputs, but not its change address."),
        button_label=_mft("Discard transaction"),
    ),

    RejectCode.SEED_CANNOT_SIGN: RejectPresentation(
        # An informational mismatch, not a warning, so it uses the neutral info icon and
        # color rather than WarningScreen's alarming yellow edges.
        # TODO: give this its own InfoScreen (LargeIconStatusScreen with the INFO icon
        # and color baked in) rather than customizing the base screen at each call site.
        screen=LargeIconStatusScreen,
        # TRANSLATOR_NOTE: Title of the screen shown when the chosen seed can't sign the psbt
        title=_mft("Seed Can't Sign"),
        text=_mft("None of the inputs in this transaction are controlled by this seed."),
        icon=SeedSignerIconConstants.INFO,
        color=GUIConstants.INFO_COLOR,
        button_label=_mft("Select a different seed"),
        # The user is choosing a different seed for this psbt, not starting over, so the
        # psbt is kept and only the seed and its parser are cleared.
        clear_psbt=False,
        clear_history=False,
        destination_name="PSBTSelectSeedView",
    ),
}



class PSBTRefusalView(View):
    """
    Renders one refused psbt, per REJECT_PRESENTATION, and routes onward.

    Reached by redirect from PSBTOverviewView, so each refusal is a real View: it can be
    screenshotted, its strings extracted for translation, and its routing asserted in a
    flow test. Subclasses below fix `code` so the named cases can be referred to
    directly.
    """
    code: str = None

    # Further codes a named subclass also stands for. Each is still drawn from its own
    # REJECT_PRESENTATION entry; this only decides which View class it routes to.
    also_codes: tuple = ()

    def __init__(self, code: str = None, message: str = None, **details):
        super().__init__()
        self.code = code if code is not None else self.code
        self.message = message
        # Upstream's per-error fields (derivation_path, change_num), where the parser
        # supplied them.
        self.details = details
        self.presentation = REJECT_PRESENTATION.get(self.code, RejectPresentation())


    def get_text(self) -> str:
        p = self.presentation
        if p.text is not None:
            return _(p.text)
        # The parser's own message, which names the offending value.
        text = self.message or _("This transaction could not be verified.")
        if p.tip:
            # Single newline, not a blank line: the warning screen's text box fits
            # about five lines and a blank one costs a whole line.
            text += "\n" + _(p.tip)
        return text


    def run(self):
        p = self.presentation
        text = self.get_text()

        kwargs = dict(
            title=_(p.title),
            status_headline=_(p.headline) if p.headline else None,
            text=text,
            button_data=[ButtonOption(p.button_label)],
            show_back_button=False,
        )
        if p.icon:
            kwargs["status_icon_name"] = p.icon
        if p.color:
            kwargs["status_color"] = p.color

        self.run_screen(p.screen or WarningScreen, **kwargs)

        if p.clear_psbt:
            self.controller.psbt = None
        self.controller.psbt_parser = None
        self.controller.psbt_seed = None
        # Whichever signer was selected, it isn't signing this psbt.
        self.controller.psbt_sign_with_satochip = False

        # Named rather than referenced directly so the table can sit above the Views it
        # points at. test_every_reject_code_has_a_reachable_destination resolves them all.
        return Destination(globals()[p.destination_name], clear_history=True)



class PSBTOutputOwnershipClaimFailedView(PSBTRefusalView):
    """
    An output claims a key this seed does not derive -- how a fake change output is
    dressed up as the user's own. Shows a dire warning and discards the psbt.
    """
    code = RejectCode.FORGED_OUTPUT_OWNERSHIP
    DISCARD = ButtonOption("Discard transaction")



class PSBTInputOwnershipClaimFailedView(PSBTRefusalView):
    """
    An input claims a key this seed does not derive. Unsignable rather than dangerous,
    so a plain warning; the psbt is still discarded.
    """
    code = RejectCode.FORGED_INPUT_OWNERSHIP
    DISCARD = ButtonOption("Discard transaction")



class PSBTSeedCannotSignView(PSBTRefusalView):
    """
    This seed can't sign any of the psbt's inputs. Routes back to seed selection, keeping
    the psbt, so the user can pick another.
    """
    code = RejectCode.SEED_CANNOT_SIGN
    SELECT_DIFFERENT_SEED = ButtonOption("Select a different seed")


class PSBTInputAmountVerificationFailedView(PSBTRefusalView):
    """
    An input's declared amount is unproven or false, so the fee cannot be trusted. Shows
    a dire warning and discards the psbt.
    """
    code = RejectCode.UTXO_MISMATCH
    also_codes = (RejectCode.INVALID_WITNESS_UTXO,)
    DISCARD = ButtonOption("Discard transaction")



class PSBTMissingInputUtxoView(PSBTRefusalView):
    """An input is missing the utxo it spends. Malformed rather than hostile."""
    code = RejectCode.MISSING_UTXO
    DISCARD = ButtonOption("Discard transaction")



class PSBTMissingInputScriptView(PSBTRefusalView):
    """An input commits to a script the psbt did not supply. Malformed rather than hostile."""
    code = RejectCode.MISSING_INPUT_SCRIPT
    DISCARD = ButtonOption("Discard transaction")



class PSBTInputScriptMismatchView(PSBTRefusalView):
    """
    An input supplies a script other than the one its scriptPubKey commits to. Treated
    as an attack: a dire warning, and the psbt is discarded.
    """
    code = RejectCode.SCRIPT_HASH_MISMATCH
    DISCARD = ButtonOption("Discard transaction")



class PSBTExtraneousInputScriptView(PSBTRefusalView):
    """
    An input supplies a redeem or witness script its scriptPubKey doesn't commit to. Not
    graded as an attack or a mistake.
    """
    code = RejectCode.EXTRANEOUS_REDEEM_SCRIPT
    also_codes = (RejectCode.EXTRANEOUS_WITNESS_SCRIPT,)
    DISCARD = ButtonOption("Discard transaction")



class PSBTNegativeFeeView(PSBTRefusalView):
    """The outputs spend more than the inputs bring in. Malformed rather than hostile."""
    code = RejectCode.NEGATIVE_FEE
    DISCARD = ButtonOption("Discard transaction")



class PSBTMalformedOpReturnView(PSBTRefusalView):
    """An OP_RETURN script is not made of complete pushes. Malformed rather than hostile."""
    code = RejectCode.MALFORMED_OP_RETURN
    DISCARD = ButtonOption("Discard transaction")


class PSBTOutputOwnershipContradictionView(PSBTRefusalView):
    """
    An output pays a key this seed derives while the psbt attributes it to another
    wallet. Upstream folds this into its output contradiction error.
    """
    code = RejectCode.MISLABELED_OUTPUT_OWNERSHIP
    DISCARD = ButtonOption("Discard transaction")



class PSBTSurplusDerivationPathsView(PSBTRefusalView):
    """An output claims more derivation paths than it can use."""
    code = RejectCode.SURPLUS_DERIVATIONS
    DISCARD = ButtonOption("Discard transaction")



class PSBTMixedDerivationPathTypesView(PSBTRefusalView):
    """An input or output declares both ecdsa and taproot derivation paths."""
    code = RejectCode.MIXED_DERIVATION_MAPS
    DISCARD = ButtonOption("Discard transaction")



class PSBTInputOwnershipContradictionView(PSBTRefusalView):
    """
    An input claims one of this seed's keys, but its committed script doesn't use that
    key. Treated as an attack: a dire warning, and the psbt is discarded.
    """
    code = RejectCode.INPUT_OWNERSHIP_CONTRADICTION
    DISCARD = ButtonOption("Discard transaction")



class PSBTUnsupportedDerivationPathView(PSBTRefusalView):
    """A claim on this seed's master key, or an input path too short for a wallet."""
    code = RejectCode.UNSUPPORTED_DERIVATION_PATH
    DISCARD = ButtonOption("Discard transaction")



class PSBTUnsupportedScriptPathView(PSBTRefusalView):
    """This seed could only sign through a taproot script path spend (not supported)."""
    code = RejectCode.UNSUPPORTED_SCRIPT_PATH
    DISCARD = ButtonOption("Discard transaction")



class PSBTUnexpectedChangeDerivationPathView(PSBTRefusalView):
    """
    An output comes back to this seed at a derivation path the wallet this transaction
    spends from does not use. The coins are still the seed's, but the coordinator will
    never scan that path. A dire warning that shows the path, named as a derivation path
    so the user has a term to search for.
    """
    code = RejectCode.UNREACHABLE_CHANGE_PATH
    DISCARD = ButtonOption("Discard transaction")

    def __init__(self, code: str = None, message: str = None, derivation_path: list[int] = None, **details):
        super().__init__(code=code, message=message, **details)
        self.derivation_path = derivation_path


    def get_text(self) -> str:
        if self.derivation_path is None:
            return super().get_text()
        # TRANSLATOR_NOTE: Variable is a derivation path such as "m/84'/0'/0'/5/0", shown on its own line, where this transaction sends funds back to the user's seed. "Our" refers to SeedSigner.
        return _("{}\nfailed our safety checks.").format(bip32.path_to_str(self.derivation_path).replace("h", "'"))



class PSBTUnverifiableMixedInputBasePathsView(PSBTRefusalView):
    """Single sig segwit v0 inputs from several wallets, some without a non_witness_utxo."""
    code = RejectCode.UNVERIFIABLE_MIXED_INPUT_PATHS
    DISCARD = ButtonOption("Discard transaction")



class PSBTUnsortedMultisigKeysView(PSBTRefusalView):
    """A multisig output holding this seed's key lists its keys out of BIP-67 order."""
    code = RejectCode.UNSORTED_MULTISIG_KEYS
    DISCARD = ButtonOption("Discard transaction")



# The named subclasses above, keyed by the code each one fixes. A code without one is
# rendered by PSBTRefusalView itself; give a code its own subclass when it is worth
# naming in a flow test or a screenshot, and it lands here automatically.
REFUSAL_VIEWS = {
    code: cls
    for cls in PSBTRefusalView.__subclasses__()
    for code in (cls.code, *cls.also_codes)
}


def refusal_destination(error: InvalidPSBTError) -> Destination:
    """Where a refused psbt goes: the View for its code, carrying its message."""
    presentation = REJECT_PRESENTATION.get(error.code, RejectPresentation())
    view_args = dict(code=error.code, message=str(error))
    if getattr(error, "derivation_path", None) is not None:
        view_args["derivation_path"] = list(error.derivation_path)
    return Destination(
        REFUSAL_VIEWS.get(error.code, PSBTRefusalView),
        view_args=view_args,
        # Set clear_history to disable returning via BACK button
        clear_history=presentation.clear_history,
    )



def seedless_multisig_parser(controller, settings) -> PSBTParser:
    """
    Parse the loaded multisig psbt with no key to verify against, for card signing:
    the card holds the key, so there is no BIP32 tree here. Change can then only be
    identified by the loaded descriptor, if any. Raises InvalidPSBTError on refusal.
    """
    parser = PSBTParser(
        controller.psbt,
        network=settings.get_value(SettingsConstants.SETTING__NETWORK),
        multisig_descriptor=controller.multisig_wallet_descriptor,
    )
    parser.parse()
    return parser



class PSBTOverviewView(View):
    def __init__(self):
        super().__init__()

        self.loading_screen = None

        if (not self.controller.psbt_parser
                and self.controller.psbt_seed is None
                and self.controller.psbt_sign_with_satochip):
            # Card multisig: the parser was dropped to re-read the psbt with a newly
            # loaded descriptor (see MultisigWalletDescriptorView). There is no seed to
            # hand the constructor, so it is parsed seedless, as it was the first time.
            try:
                self.controller.psbt_parser = seedless_multisig_parser(self.controller, self.settings)
            except InvalidPSBTError as e:
                logger.info("Refusing psbt: %s (%s)", e, e.code)
                self.set_redirect(refusal_destination(e))
            return

        if not self.controller.psbt_parser or self.controller.psbt_parser.seed != self.controller.psbt_seed:
            # The PSBTParser takes a while to read the PSBT. Run the loading screen while
            # we wait.
            from seedsigner.gui.screens.screen import LoadingScreenThread
            self.loading_screen = LoadingScreenThread(text=_("Parsing PSBT..."))
            self.loading_screen.start()
                
            try:
                from seedsigner.controller import Controller as _Controller
                self.controller.psbt_parser = PSBTParser(
                    self.controller.psbt,
                    seed=self.controller.psbt_seed,
                    network=self.settings.get_value(SettingsConstants.SETTING__NETWORK),
                    reference_time=getattr(self.controller, "psbt_source_time", None),
                    block_anchor=(_Controller.RELEASE_BLOCK_HEIGHT, _Controller.RELEASE_BLOCK_TIME),
                    multisig_descriptor=self.controller.multisig_wallet_descriptor,
                )
            except InvalidPSBTError as e:
                # A deliberate refusal, not a crash: the psbt is parseable but unsafe to
                # present, or not this seed's to sign. Redirect to the View that renders
                # this code -- see REJECT_PRESENTATION.
                logger.info("Refusing psbt: %s (%s)", e, e.code)
                self.set_redirect(refusal_destination(e))
                return
            finally:
                self.loading_screen.stop()


    def run(self):
        from seedsigner.gui.screens.psbt_screens import PSBTOverviewScreen

        psbt_parser = self.controller.psbt_parser

        change_data = psbt_parser.change_data
        """
            change_data = [
                {
                    'output_index': 0,
                    'address': 'bc1q............',
                    'amount': 397621401,
                    'verified_derivation_path':
                        [2147483696, 2147483649, 2147483648, 2147483650, 1, 0],
                }, {},
            ]
        """
        num_change_outputs = 0
        num_self_transfer_outputs = 0
        for change_output in change_data:
            # PSBTParser has already rejected any derivation a wallet could not
            # scan for, so all that's left here is which branch it sits on.
            if PSBTParser.is_change_branch(change_output["verified_derivation_path"]):
                num_change_outputs += 1
            else:
                num_self_transfer_outputs += 1

        # Run the overview screen
        selected_menu_num = self.run_screen(
            PSBTOverviewScreen,
            # Value burned in an OP_RETURN leaves the wallet like any payment;
            # PSBTMathView counts it the same way.
            spend_amount=psbt_parser.spend_amount + psbt_parser.op_return_amount,
            change_amount=psbt_parser.change_amount,
            fee_amount=psbt_parser.fee_amount,
            num_inputs=psbt_parser.num_inputs,
            num_self_transfer_outputs=num_self_transfer_outputs,
            num_change_outputs=num_change_outputs,
            destination_addresses=psbt_parser.destination_addresses,
            op_return_amounts=psbt_parser.op_return_amounts,
            is_high_fee_tx=psbt_parser.is_high_fee,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            self.controller.psbt_seed = None
            return Destination(BackStackView)

        if key_path_review_policy(psbt_parser, self.settings):
            return Destination(PSBTMultisigKeyPathsView)

        if psbt_parser.unidentified_change_outputs:
            return Destination(PSBTIdentifyChangeView)

        return post_overview_destination(psbt_parser)



def pending_risk_warnings(psbt_parser: PSBTParser) -> set[str]:
    """The risk warnings PSBTRiskWarningView still has to show."""
    # HIGH_FEE and the DIRE ones have screens of their own: PSBTHighFeeWarningView and
    # PSBTDireRiskWarningView.
    return psbt_parser.risk_warnings - RiskWarning.INFORMATIONAL - {RiskWarning.HIGH_FEE, *RiskWarning.DIRE}



def post_overview_destination(psbt_parser: PSBTParser, skip_current_view: bool = False, high_fee_acknowledged: bool = False, num_dire_acknowledged: int = 0) -> Destination:
    """
    Where review continues once the overview (and any interstitial after it) is done.
    num_dire_acknowledged counts the RiskWarning.DIRE screens already shown.
    """
    if num_dire_acknowledged < len(dire_risk_warnings(psbt_parser)):
        return Destination(
            PSBTDireRiskWarningView,
            view_args={"warning_num": num_dire_acknowledged},
            skip_current_view=skip_current_view,
        )

    if psbt_parser.is_high_fee and not high_fee_acknowledged:
        return Destination(
            PSBTHighFeeWarningView,
            view_args={"warning_threshold_percent": psbt_parser.HIGH_FEES_WARNING_THRESHOLD},
            skip_current_view=skip_current_view,
        )

    if pending_risk_warnings(psbt_parser):
        return Destination(PSBTRiskWarningView, skip_current_view=skip_current_view)

    # expecting p2sh (legacy multisig) and p2pkh to have no policy set
    # skip change warning and psbt math view
    if psbt_parser.policy == None:
        return Destination(PSBTUnsupportedScriptTypeWarningView, skip_current_view=skip_current_view)

    elif psbt_parser.change_amount == 0:
        return Destination(PSBTNoChangeWarningView, skip_current_view=skip_current_view)

    else:
        return Destination(PSBTMathView, skip_current_view=skip_current_view)



def dire_risk_warnings(psbt_parser: PSBTParser) -> list[tuple]:
    """
    One (code, details) per PSBTDireRiskWarningView screen, in the order they are shown.
    details is the (change path, other base path) pair for an unusual change path.
    """
    warnings = []
    for code in RiskWarning.DIRE:
        if code not in psbt_parser.risk_warnings:
            continue
        if code == RiskWarning.UNUSUAL_CHANGE_PATH:
            warnings += [(code, paths) for paths in psbt_parser.unusual_change_paths]
        else:
            warnings.append((code, None))
    return warnings



def shorten_derivation_path(derivation_path: list[int], max_length: int = 28) -> str:
    """
    The path as text, with the middle cut out of one too long for a line. It comes from
    the psbt, which can make it up to 255 levels deep. Both ends are kept: the start says
    whose account it is, the end says where in it.
    """
    text = bip32.path_to_str(list(derivation_path)).replace("h", "'")
    if len(text) <= max_length:
        return text
    tail = (max_length - 3) // 2
    return text[:max_length - 3 - tail] + "..." + text[-tail:]



def key_path_review_policy(psbt_parser: PSBTParser, settings) -> str | None:
    """
    SETTING__MULTISIG_KEY_PATHS, if this psbt still needs PSBTMultisigKeyPathsView:
    its cosigners' paths are unusual, no loaded descriptor accounts for its inputs,
    and the user hasn't already chosen to continue past the warning.
    """
    if not psbt_parser.has_nonstandard_key_paths or psbt_parser.inputs_match_descriptor:
        return None
    policy = settings.get_value(SettingsConstants.SETTING__MULTISIG_KEY_PATHS)
    if policy == SettingsConstants.MULTISIG_KEY_PATHS__OFF:
        return None
    if psbt_parser.key_path_irregularity == PSBTParser.KEY_PATHS__MIXED_ACCOUNTS:
        # An everyday provider layout, and the user may not have the descriptor to
        # hand: worth a check, never a refusal.
        policy = SettingsConstants.MULTISIG_KEY_PATHS__WARN
    if policy == SettingsConstants.MULTISIG_KEY_PATHS__WARN and psbt_parser.key_paths_acknowledged:
        return None
    return policy



class PSBTMultisigKeyPathsView(View):
    """
    The multisig's cosigners sit at different accounts (e.g. a managed-multisig
    provider keeping its key at m/48h/1h/778h/2h, issue #477), at paths no
    coordinator derives by default, or don't agree on a scheme. Honest wallets do
    this, but so would a psbt built for a lookalike wallet, and only the wallet's
    descriptor tells them apart. Mixed accounts only ever warn; see
    key_path_review_policy. Per SETTING__MULTISIG_KEY_PATHS
    the user either has to load a matching descriptor (Block) or may continue
    without one (Warn).
    """
    LOAD_DESCRIPTOR = ButtonOption("Load descriptor")
    CONTINUE = ButtonOption("Continue")
    DISCARD = ButtonOption("Discard transaction")

    def run(self):
        psbt_parser: PSBTParser = self.controller.psbt_parser
        if not psbt_parser:
            # Should not be able to get here
            return Destination(MainMenuView)

        policy = key_path_review_policy(psbt_parser, self.settings)
        if policy is None:
            return Destination(PSBTOverviewView, skip_current_view=True)

        if self.controller.multisig_wallet_descriptor:
            # TRANSLATOR_NOTE: The loaded multisig descriptor does not describe the wallet this transaction spends from
            text = _("The loaded descriptor doesn't match this transaction's inputs.")
        elif psbt_parser.key_path_irregularity == PSBTParser.KEY_PATHS__MIXED_ACCOUNTS:
            # TRANSLATOR_NOTE: Multisig cosigners use different account numbers in their derivation paths
            text = _("Cosigners use different accounts. Load the descriptor to verify.")
        else:
            # TRANSLATOR_NOTE: Shown under "Unusual Key Paths" when multisig cosigners are on non-standard derivation paths
            text = _("Load the wallet descriptor to sign.")

        if policy == SettingsConstants.MULTISIG_KEY_PATHS__BLOCK:
            button_data = [self.LOAD_DESCRIPTOR, self.DISCARD]
        else:
            button_data = [self.LOAD_DESCRIPTOR, self.CONTINUE]

        selected_menu_num = self.run_screen(
            WarningScreen,
            # TRANSLATOR_NOTE: Headline when a multisig's cosigners use unusual derivation paths
            status_headline=_("Unusual Key Paths"),
            text=text,
            button_data=button_data,
            show_back_button=False,
        )

        if button_data[selected_menu_num] == self.LOAD_DESCRIPTOR:
            from seedsigner.controller import Controller
            from seedsigner.views.seed_views import LoadMultisigWalletDescriptorView
            self.controller.resume_main_flow = Controller.FLOW__PSBT
            return Destination(LoadMultisigWalletDescriptorView)

        if button_data[selected_menu_num] == self.CONTINUE:
            psbt_parser.key_paths_acknowledged = True
            if psbt_parser.unidentified_change_outputs:
                return Destination(PSBTIdentifyChangeView, skip_current_view=True)
            return post_overview_destination(psbt_parser, skip_current_view=True)

        # Discard
        self.controller.psbt = None
        self.controller.psbt_parser = None
        self.controller.psbt_seed = None
        self.controller.psbt_sign_with_satochip = False
        return Destination(MainMenuView, clear_history=True)



class PSBTIdentifyChangeView(View):
    """
    Some output looks like this multisig wallet's change, but the psbt carries no global
    xpubs to tie its other cosigner keys to the inputs' wallet. A different wallet that
    shares our key would look the same, so PSBTParser shows it as a payment. Only the
    wallet's descriptor can identify it as change.
    """
    LOAD_DESCRIPTOR = ButtonOption("Load descriptor")
    # TRANSLATOR_NOTE: Review the unidentified output as a payment, without loading a descriptor
    CONTINUE_AS_PAYMENT = ButtonOption("Continue as payment")
    CONTINUE = ButtonOption("Continue")

    def run(self):
        psbt_parser: PSBTParser = self.controller.psbt_parser
        if not psbt_parser:
            # Should not be able to get here
            return Destination(MainMenuView)

        if self.controller.multisig_wallet_descriptor:
            # TRANSLATOR_NOTE: A loaded multisig descriptor did not match an output that looked like change
            text = _("The loaded descriptor doesn't identify it. Shown as a payment.")
            button_data = [self.CONTINUE]
        else:
            # TRANSLATOR_NOTE: Multisig change can't be told apart from a payment without the wallet descriptor
            text = _("Load descriptor to identify change.")
            button_data = [self.LOAD_DESCRIPTOR, self.CONTINUE_AS_PAYMENT]

        selected_menu_num = self.run_screen(
            WarningScreen,
            # TRANSLATOR_NOTE: Headline when multisig change cannot be identified
            status_headline=_("Change Not Identified"),
            text=text,
            button_data=button_data,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        if button_data[selected_menu_num] == self.LOAD_DESCRIPTOR:
            from seedsigner.controller import Controller
            from seedsigner.views.seed_views import LoadMultisigWalletDescriptorView
            self.controller.resume_main_flow = Controller.FLOW__PSBT
            return Destination(LoadMultisigWalletDescriptorView)

        return post_overview_destination(psbt_parser, skip_current_view=True)



class PSBTDireRiskWarningView(View):
    """
    The risk warnings in RiskWarning.DIRE, each on a screen of its own. The user can still
    continue: an unusual setup can trigger either one honestly.
    """
    CONTINUE = ButtonOption("Continue")

    def __init__(self, warning_num: int = 0):
        super().__init__()
        self.warning_num = warning_num


    def run(self):
        psbt_parser: PSBTParser = self.controller.psbt_parser
        if not psbt_parser:
            # Should not be able to get here
            return Destination(MainMenuView)

        code, details = dire_risk_warnings(psbt_parser)[self.warning_num]
        if code == RiskWarning.NETWORK_MISMATCH:
            # TRANSLATOR_NOTE: Headline when a transaction is for a different bitcoin network (mainnet / testnet) than the one selected in Settings
            status_headline = _("Wrong Network?")
            if psbt_parser.network == SettingsConstants.MAINNET:
                text = _("This transaction spends testnet keys, but Settings is on mainnet.")
            else:
                # TRANSLATOR_NOTE: "Real bitcoin" as opposed to worthless testnet coins
                text = _("This transaction spends mainnet keys (real bitcoin), but Settings is on a test network.")

        else:
            change_path, other_base_path = details
            # TRANSLATOR_NOTE: Headline when change goes to a derivation path that differs from the user's other coins
            status_headline = _("Unusual Change Path")
            # TRANSLATOR_NOTE: Each variable is a derivation path. The first is where change is going, the second is where the user's other coins in this transaction are.
            text = _("Change goes to\n{}\nYour other coins are at\n{}").format(
                shorten_derivation_path(change_path), shorten_derivation_path(other_base_path)
            )

        selected_menu_num = self.run_screen(
            DireWarningScreen,
            status_headline=status_headline,
            text=text,
            button_data=[self.CONTINUE],
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        return post_overview_destination(
            psbt_parser,
            skip_current_view=True,  # Prevent going BACK to WarningViews
            num_dire_acknowledged=self.warning_num + 1,
        )



class PSBTRiskWarningView(View):
    """
        Everything PSBTParser flagged for review: conditions that don't make the
        transaction invalid, but that a user would not want to approve without
        being told.
    """
    # Most severe first; iteration order is the display order.
    RISK_TEXT = {
        # TRANSLATOR_NOTE: The fee per byte is high compared to recent blocks.
        RiskWarning.HIGH_FEE_RATE: _mft("The fee rate is high compared to recent blocks."),
        # TRANSLATOR_NOTE: The coordinator did not include the previous transactions that prove the input amounts
        RiskWarning.UNVERIFIED_INPUT_AMOUNTS: _mft("Input amounts are unproven (no previous transactions); the fee may be higher than shown."),
        # TRANSLATOR_NOTE: "Script tree" is a technical term: other conditions, besides the user's key, under which a taproot output can be spent
        RiskWarning.UNVERIFIED_TAPROOT_OUTPUT: _mft("An output may be your change, but its taproot scripts can't be verified. Shown as a payment."),
        RiskWarning.DUST_OUTPUT: _mft("One output is below the dust threshold and may be unspendable."),
        RiskWarning.FUTURE_LOCKTIME: _mft("This transaction cannot confirm until a future date."),
        # TRANSLATOR_NOTE: The transaction is locked years beyond when it was created.
        RiskWarning.LOCKTIME_FAR_FUTURE: _mft("This transaction is locked for years and cannot confirm until then."),
        # TRANSLATOR_NOTE: BIP-68 relative timelock; the delay runs from when the
        # input confirmed, so no fixed date can be shown.
        RiskWarning.RELATIVE_TIMELOCK: _mft("An input is time-locked and cannot be spent yet."),
        # TRANSLATOR_NOTE: An output's script (CLTV/CSV) locks the funds it
        # receives, so whoever gets them cannot spend them until later.
        RiskWarning.SCRIPT_TIMELOCK: _mft("An output is time-locked by its script; those funds cannot be spent until later."),
        # TRANSLATOR_NOTE: Warns that funds are coming back to the user's own wallet (as change or a self-transfer) at an address far beyond the ones this transaction spends from, which their wallet may not look far enough ahead to find.
        RiskWarning.CHANGE_ADDRESS_INDEX_BEYOND_WINDOW: _mft("Funds return to an address far beyond the ones being spent. Your wallet may not find them."),
        RiskWarning.RBF: _mft("This transaction is marked replaceable (RBF)."),
        # TRANSLATOR_NOTE: Bitcoin sent to an OP_RETURN output can never be spent by anyone
        RiskWarning.OP_RETURN_BURN: _mft("An OP_RETURN output burns bitcoin; it is destroyed, not sent."),
    }

    def run(self):
        psbt_parser: PSBTParser = self.controller.psbt_parser
        if not psbt_parser:
            # Should not be able to get here
            return Destination(MainMenuView)

        pending = pending_risk_warnings(psbt_parser)
        messages = []
        for code in self.RISK_TEXT:
            if code not in pending:
                continue
            messages.append(_(self.RISK_TEXT[code]))

        selected_menu_num = self.run_screen(
            WarningScreen,
            # TRANSLATOR_NOTE: Headline above a list of things to check before approving
            status_headline=_("Review Carefully!"),
            text="\n\n".join(messages),
            button_data=[ButtonOption("Continue")],
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        if psbt_parser.policy == None:
            return Destination(
                PSBTUnsupportedScriptTypeWarningView,
                skip_current_view=True,  # Prevent going BACK to WarningViews
            )

        elif psbt_parser.change_amount == 0:
            return Destination(
                PSBTNoChangeWarningView,
                skip_current_view=True,  # Prevent going BACK to WarningViews
            )

        return Destination(
            PSBTMathView,
            skip_current_view=True,  # Prevent going BACK to WarningViews
        )



class PSBTUnsupportedScriptTypeWarningView(View):
    def run(self):
        selected_menu_num = self.run_screen(
            WarningScreen,
            status_headline=_("Unsupported Script Type!"),
            text=_("Transaction has unsupported input script type, please verify your change addresses."),
            button_data=[ButtonOption("Continue")],
        )
        
        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        
        # Only one exit point
        # skip PSBTMathView
        return Destination(
            PSBTAddressDetailsView, view_args={"address_num": 0},
            skip_current_view=True,  # Prevent going BACK to WarningViews
        )



class PSBTNoChangeWarningView(View):
    def run(self):
        selected_menu_num = self.run_screen(
            WarningScreen,
            # TRANSLATOR_NOTE: User will receive no change back; the inputs to this transaction are fully spent
            status_headline=_("Full Spend!"),
            text=_("This transaction spends its entire input value. No change is coming back to your wallet."),
            button_data=[ButtonOption("Continue")],
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        # Only one exit point
        return Destination(
            PSBTMathView,
            skip_current_view=True,  # Prevent going BACK to WarningViews
        )



class PSBTHighFeeWarningView(View):
    def __init__(self, warning_threshold_percent: int):
        super().__init__()
        
        self.warning_threshold_percent = warning_threshold_percent
    
    def run(self):
        selected_menu_num = self.run_screen(
            DireWarningScreen,
            status_headline=_("High Fee!"),
            # TRANSLATOR_NOTE: Variable is the percentage of the total output value (excluding change) that the fee exceeds. (e.g. "This transaction has a fee higher than 25% of the total output value (excluding change).") If your language uses the percent sign ("%"), your translation must also use two percent signs ("%%") due to python formatting oddities. "{}%%" will be rendered as "25%".
            text=_("This transaction has a fee higher than {}%% of the total output value (excluding change).").format(self.warning_threshold_percent).replace("%%", "%"),
            button_data=[ButtonOption("Continue")],
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        # A high fee can come with other risk warnings and/or no change
        return post_overview_destination(
            self.controller.psbt_parser,
            skip_current_view=True,  # Prevent going BACK to WarningViews
            high_fee_acknowledged=True,
            num_dire_acknowledged=len(dire_risk_warnings(self.controller.psbt_parser)),
        )



class PSBTMathView(View):
    """
        Follows the Overview pictogram. Shows:
        + total input value
        - recipients' value
        - fees
        -------------------
        + change value
    """
    def run(self):
        from seedsigner.gui.screens.psbt_screens import PSBTMathScreen
        psbt_parser: PSBTParser = self.controller.psbt_parser
        if not psbt_parser:
            # Should not be able to get here
            return Destination(MainMenuView)
        
        selected_menu_num = self.run_screen(
            PSBTMathScreen,
            input_amount=psbt_parser.verified_input_amount,
            num_inputs=psbt_parser.num_inputs,
            spend_amount=psbt_parser.spend_amount,
            num_recipients=psbt_parser.num_destinations,
            fee_amount=psbt_parser.fee_amount,
            change_amount=psbt_parser.change_amount,
            # An OP_RETURN carrying value is value leaving the wallet with no
            # recipient. It gets its own "burned" line so that
            # inputs - spend - burned - fee == change holds on screen.
            burn_amount=psbt_parser.op_return_amount,
            is_high_fee_tx=psbt_parser.is_high_fee,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        if len(psbt_parser.destination_addresses) > 0:
            return Destination(PSBTAddressDetailsView, view_args={"address_num": 0})

        elif psbt_parser.num_change_outputs > 0:
            # This is a self-transfer
            return Destination(PSBTChangeDetailsView, view_args={"change_address_num": 0})

        elif psbt_parser.num_op_returns > 0:
            # No recipient and no change, so every output is an OP_RETURN
            return Destination(PSBTOpReturnView)

        else:
            return Destination(PSBTFinalizeView)



class PSBTAddressDetailsView(View):
    """
        Shows the recipient's address and amount they will receive
    """
    def __init__(self, address_num):
        super().__init__()
        self.address_num = address_num


    def run(self):
        from seedsigner.gui.screens.psbt_screens import PSBTAddressDetailsScreen
        psbt_parser: PSBTParser = self.controller.psbt_parser

        if not psbt_parser:
            # Should not be able to get here
            raise Exception("Routing error")

        # TRANSLATOR_NOTE: Future-tense used to indicate that this transaction will send this amount, as opposed to "Send" on its own which could be misread as an instant command (e.g. "Send Now").
        title = _("Will Send")
        if psbt_parser.num_destinations > 1:
            title += f" (#{self.address_num + 1})"

        button_data = []
        if self.address_num < psbt_parser.num_destinations - 1:
            button_data.append(ButtonOption("Next recipient"))
        else:
            # TRANSLATOR_NOTE: Short for "Next step"
            button_data.append(ButtonOption("Next"))

        selected_menu_num = self.run_screen(
            PSBTAddressDetailsScreen,
            title=title,
            button_data=button_data,
            address=psbt_parser.destination_addresses[self.address_num],
            amount=psbt_parser.destination_amounts[self.address_num],
        )
        
        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        if self.address_num < len(psbt_parser.destination_addresses) - 1:
            # Show the next receive addr
            return Destination(PSBTAddressDetailsView, view_args={"address_num": self.address_num + 1})

        elif psbt_parser.change_amount > 0:
            # Move on to display change
            return Destination(PSBTChangeDetailsView, view_args={"change_address_num": 0})

        elif psbt_parser.num_op_returns > 0:
            return Destination(PSBTOpReturnView)

        else:
            # There's no change output to verify. Move on to sign the PSBT.
            return Destination(PSBTFinalizeView)



class BasePSBTChangeView(View):
    """
    Base class for the Views that step through the psbt's change outputs, one
    change_address_num at a time.
    """
    def __init__(self, change_address_num: int):
        super().__init__()
        self.change_address_num = change_address_num


    def get_next_destination(self, skip_current_view: bool = False) -> Destination:
        """
        Where the flow goes once the user moves on from this change output.
        skip_current_view leaves this View out of the history, so that BACK from the next
        screen does not return to it.
        """
        psbt_parser: PSBTParser = self.controller.psbt_parser
        if self.change_address_num < psbt_parser.num_change_outputs - 1:
            return Destination(PSBTChangeDetailsView, view_args={"change_address_num": self.change_address_num + 1}, skip_current_view=skip_current_view)

        elif psbt_parser.num_op_returns > 0:
            return Destination(PSBTOpReturnView, skip_current_view=skip_current_view)

        else:
            # There's no more change to verify. Move on to sign the PSBT.
            return Destination(PSBTFinalizeView, skip_current_view=skip_current_view)



class PSBTChangeDetailsView(BasePSBTChangeView):
    NEXT = ButtonOption("Next")
    SKIP_VERIFICATION = ButtonOption("Skip verification")
    VERIFY_MULTISIG = ButtonOption("Verify multisig change")
    # Its own option rather than relabelling VERIFY_MULTISIG: that is a class attribute,
    # so relabelling it once relabelled every later change screen too.
    VERIFY_MULTISIG_ADDR = ButtonOption("Verify multisig addr")

    def run(self):
        from seedsigner.gui.screens.psbt_screens import PSBTChangeDetailsScreen
        psbt_parser: PSBTParser = self.controller.psbt_parser

        if not psbt_parser:
            # Should not be able to get here
            return Destination(MainMenuView)

        change_data = psbt_parser.get_change_data(change_num=self.change_address_num)
        """
            change_data:
            {
                'output_index': 0,
                'address': 'bc1q............',
                'amount': 397621401,
                'verified_derivation_path':
                    [2147483696, 2147483649, 2147483648, 2147483650, 1, 0],
                'address_index_beyond_window': False,
            }
        """

        # The parser proved this derivation path belongs to this seed before recording
        # the output as change, so the view reads the verified path rather than the
        # coordinator's claimed fingerprint/derivation strings.
        verified_derivation_path = change_data.get("verified_derivation_path")
        path_ints = list(verified_derivation_path) if verified_derivation_path else []

        if self.controller.psbt_seed:
            seed_fingerprint = self.controller.psbt_seed.get_fingerprint(
                self.settings.get_value(SettingsConstants.SETTING__NETWORK)
            )
        else:
            master_fp = getattr(psbt_parser, "master_fingerprint", None)
            seed_fingerprint = hexlify(master_fp).decode() if master_fp else None

        # 'm/84h/1h/0h/1/0' would be a change addr while 'm/84h/1h/0h/0/0' is a self-receive.
        # Safe to read from the verified path here: PSBTParser has already refused any
        # path whose prefix does not match one the inputs demonstrate, so an output that
        # reaches this point sits where this wallet actually keeps its keys.
        is_change_derivation_path = PSBTParser.is_change_branch(path_ints)
        derivation_path_addr_index = path_ints[-1] & 0x7FFFFFFF if path_ints else 0

        if is_change_derivation_path:
            # TRANSLATOR_NOTE: The amount you're receiving back from the transaction
            title = _("Your Change")
        else:
            title = _("Self-Transfer")

        render_change_as = PSBTChangeDetailsScreen.RENDER_CHANGE_AS__UNDECORATED
        if psbt_parser.is_multisig:
            # Multisig change is verified against the user's descriptor as soon as it is
            # loaded (VerifyMultisigWalletDescriptorView), inputs first, then every change
            # output; a descriptor that fails never gets this far. So once a verified
            # descriptor is recorded, this output has already passed.
            if psbt_parser.verified_multisig_descriptor is not None:
                render_change_as = PSBTChangeDetailsScreen.RENDER_CHANGE_AS__VERIFIED
                button_data = [self.NEXT]

            else:
                # Have the Screen offer to load in the multisig descriptor. When the
                # cosigners resolve, the parser has already verified this change output,
                # so the descriptor check adds no guarantee; it is still offered, which
                # keeps the user in the habit of having their descriptor to hand.
                if is_change_derivation_path:
                    verify_multisig = self.VERIFY_MULTISIG
                else:
                    verify_multisig = self.VERIFY_MULTISIG_ADDR
                button_data = [verify_multisig, self.SKIP_VERIFICATION]

                if not psbt_parser.are_cosigners_resolved:
                    # Our key is one of this output's keys, but the other keys could
                    # belong to anyone. (The fork normally shows such an output as a
                    # payment until a descriptor identifies it -- see
                    # PSBTIdentifyChangeView -- so this is a safety net.)
                    render_change_as = PSBTChangeDetailsScreen.RENDER_CHANGE_AS__WARNING
                    if is_change_derivation_path:
                        # TRANSLATOR_NOTE: The amount you're receiving back from the transaction, not yet verified as going to your wallet
                        title = _("Unverified Change")
                    else:
                        title = _("Unverified Self-Transfer")

        else:
            # Single sig. PSBTParser already proved the output pays this seed; re-derive
            # the address here as an independent second check.
            is_change_addr_verified = False
            try:
                from embit import script
                from embit.networks import NETWORKS

                if is_change_derivation_path:
                    loading_screen_text = _("Verifying Change...")
                else:
                    loading_screen_text = _("Verifying Self-Transfer...")
                from seedsigner.gui.screens.screen import LoadingScreenThread
                loading_screen = LoadingScreenThread(text=loading_screen_text)
                loading_screen.start()

                # convert change address to script pubkey to get script type
                pubkey = script.address_to_scriptpubkey(change_data["address"])
                script_type = pubkey.script_type()

                # extract derivation path to get wallet and change derivation
                change_path = bip32.path_to_str(path_ints[-2:])[2:] if len(path_ints) >= 2 else ""
                wallet_path_list = path_ints[:-2]
                wallet_path = bip32.path_to_str(wallet_path_list)

                if self.controller.psbt_seed:
                    xpub = self.controller.psbt_seed.get_xpub(
                        wallet_path=wallet_path,
                        network=self.settings.get_value(SettingsConstants.SETTING__NETWORK)
                    )
                    xpub_key = xpub.derive(change_path).key
                else:
                    rel_wallet_path_list = wallet_path_list[len(psbt_parser.root_path):]
                    rel_wallet_path = (
                        bip32.path_to_str(rel_wallet_path_list)[2:]
                        if rel_wallet_path_list
                        else ""
                    )
                    xpub = (
                        psbt_parser.root.derive(rel_wallet_path)
                        if rel_wallet_path
                        else psbt_parser.root
                    )
                    xpub_key = xpub.derive(change_path).key

                network = self.settings.get_value(SettingsConstants.SETTING__NETWORK)
                scriptcall = getattr(script, script_type)
                if script_type == "p2sh":
                    # single sig only so p2sh is always p2sh-p2wpkh
                    calc_address = script.p2sh(script.p2wpkh(xpub_key)).address(
                        network=NETWORKS[SettingsConstants.map_network_to_embit(network)]
                    )
                elif change_data.get("taproot_merkle_root"):
                    # The wallet's own script tree, matched by PSBTParser
                    tweaked_key = xpub_key.taproot_tweak(change_data["taproot_merkle_root"])
                    calc_address = script.Script(b"\x51\x20" + tweaked_key.xonly()).address(
                        network=NETWORKS[SettingsConstants.map_network_to_embit(network)]
                    )
                else:
                    # single sig so this handles p2wpkh, p2pkh, and p2tr without a script tree
                    calc_address = scriptcall(xpub_key).address(
                        network=NETWORKS[SettingsConstants.map_network_to_embit(network)]
                    )

                if change_data["address"] == calc_address:
                    is_change_addr_verified = True

            finally:
                loading_screen.stop()

            if not is_change_addr_verified:
                return Destination(PSBTAddressVerificationFailedView, view_args=dict(is_change=is_change_derivation_path, is_multisig=False), clear_history=True)

            render_change_as = PSBTChangeDetailsScreen.RENDER_CHANGE_AS__VERIFIED
            button_data = [self.NEXT]

        selected_menu_num = self.run_screen(
            PSBTChangeDetailsScreen,
            title=title,
            button_data=button_data,
            address=change_data.get("address"),
            amount=change_data.get("amount"),
            is_multisig=psbt_parser.is_multisig,
            fingerprint=seed_fingerprint or "",
            derivation_path=bip32.path_to_str(path_ints) if path_ints else "",
            is_change_derivation_path=is_change_derivation_path,
            derivation_path_addr_index=derivation_path_addr_index,
            render_change_as=render_change_as,
            is_address_index_beyond_window=bool(change_data.get("address_index_beyond_window")),
            is_unusual_path=bool(change_data.get("is_unusual_path")),
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.SKIP_VERIFICATION and not psbt_parser.are_cosigners_resolved:
            return Destination(PSBTUnverifiedChangeWarningView, view_args={"change_address_num": self.change_address_num})

        elif button_data[selected_menu_num] == self.NEXT or button_data[selected_menu_num] == self.SKIP_VERIFICATION:
            return self.get_next_destination()

        elif button_data[selected_menu_num] in (self.VERIFY_MULTISIG, self.VERIFY_MULTISIG_ADDR):
            from seedsigner.controller import Controller
            from seedsigner.views.seed_views import LoadMultisigWalletDescriptorView
            self.controller.resume_main_flow = Controller.FLOW__PSBT
            return Destination(LoadMultisigWalletDescriptorView)



class PSBTUnverifiedChangeWarningView(BasePSBTChangeView):
    """
    Reached when the user skips verifying a multisig change output in a psbt whose
    inputs' cosigners are unresolved, for example because the psbt omits the optional
    global xpubs.

    We proved that our key is one of the output's keys. But the other keys could belong
    to anyone. Only the user's descriptor can confirm them. The user can continue after
    acknowledging the risk, or go BACK to the change screen to load the descriptor.
    """
    PROCEED_ANYWAY = ButtonOption("Proceed anyway")

    def run(self):
        psbt_parser: PSBTParser = self.controller.psbt_parser
        change_data = psbt_parser.get_change_data(change_num=self.change_address_num)
        if PSBTParser.is_change_branch(change_data["verified_derivation_path"]):
            status_headline = _("Unverified Change")
        else:
            status_headline = _("Unverified Self-Transfer")

        button_data = [self.PROCEED_ANYWAY]
        selected_menu_num = self.run_screen(
            DireWarningScreen,
            title=_("Caution"),
            status_headline=status_headline,
            text=_("This address can't be verified as yours unless you scan your descriptor."),
            button_data=button_data,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.PROCEED_ANYWAY:
            # The user has accepted the risk. BACK from the next screen returns to the
            # change screen, not to this warning.
            return self.get_next_destination(skip_current_view=True)



class PSBTInputDescriptorMismatchView(View):
    """
    Reached when the descriptor the user just loaded does not derive the address of an
    input this seed owns (RejectCode.INPUT_DESCRIPTOR_MISMATCH).

    The usual cause is the user loading the wrong descriptor, but a forged descriptor
    fails the same way. We give this the "Dire Warning" level. The back button returns to
    the prompt to load a descriptor, so the user can try another one. Every descriptor
    they load faces the same check.
    """
    DISCARD = ButtonOption("Discard transaction")

    def run(self):
        button_data = [self.DISCARD]
        selected_menu_num = self.run_screen(
            DireWarningScreen,
            title=_("Wrong Descriptor"),
            status_headline=_("Descriptor Mismatch"),
            text=_("This descriptor is not for the wallet this transaction spends from."),
            button_data=button_data,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.DISCARD:
            # We're done with this PSBT. Route back to MainMenuView, which clears all
            # ephemeral data (except in-memory seeds).
            # Set clear_history to disable returning via BACK button.
            return Destination(MainMenuView, clear_history=True)



class PSBTAddressVerificationFailedView(View):
    """
    Reached when a change or self-transfer output fails address verification. Shows a dire
    warning and discards the psbt to the main menu.
    """
    def __init__(self, is_change: bool = True, is_multisig: bool = False):
        super().__init__()
        self.is_change = is_change
        self.is_multisig = is_multisig


    def run(self):
        if self.is_multisig:
            # The descriptor was checked against this seed's inputs first (see
            # PSBTParser.verify_multisig_descriptor), so this is not simply the wrong
            # descriptor: the output pays some other multisig that holds this seed's key.
            # TRANSLATOR_NOTE: Variable is either "change" or "self-transfer".
            text = _("The descriptor matches the transaction's inputs, but not its {} address.").format(_("change") if self.is_change else _("self-transfer"))
        else:
            # TRANSLATOR_NOTE: Variable is either "change" or "self-transfer".
            text = _("Transaction's {} address could not be generated from your seed.").format(_("change") if self.is_change else _("self-transfer"))
        
        self.run_screen(
            DireWarningScreen,
            title=_("Suspicious Transaction"),
            status_headline=_("Address Verification Failed"),
            text=text,
            button_data=[ButtonOption("Discard transaction")],
            show_back_button=False,
        )

        # We're done with this PSBT. Route back to MainMenuView, which clears all ephemeral
        # data (except in-memory seeds).
        # Set clear_history to disable returning via BACK button.
        return Destination(MainMenuView, clear_history=True)



class PSBTOpReturnView(View):
    """
        Shows the OP_RETURN data, one output at a time.
    """
    def __init__(self, op_return_num: int = 0):
        super().__init__()
        self.op_return_num = op_return_num

    def run(self):
        from seedsigner.gui.screens.psbt_screens import PSBTOpReturnScreen
        psbt_parser: PSBTParser = self.controller.psbt_parser

        if not psbt_parser:
            # Should not be able to get here
            raise Exception("Routing error")

        if psbt_parser.num_op_returns > 1:
            # TRANSLATOR_NOTE: Title for one of several OP_RETURN outputs (e.g. "OP_RETURN (#2)"). "OP_RETURN" is a technical term, should probably NOT be translated in most languages
            title = _("OP_RETURN (#{})").format(self.op_return_num + 1)
        else:
            # TRANSLATOR_NOTE: Technical term, should probably NOT be translated in most languages
            title = _("OP_RETURN")
        button_data = [ButtonOption("Next")]

        selected_menu_num = self.run_screen(
            PSBTOpReturnScreen,
            title=title,
            button_data=button_data,
            op_return_data=psbt_parser.op_return_data[self.op_return_num],
            burn_amount=psbt_parser.op_return_amounts[self.op_return_num],
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        if self.op_return_num < psbt_parser.num_op_returns - 1:
            return Destination(PSBTOpReturnView, view_args={"op_return_num": self.op_return_num + 1})

        return Destination(PSBTFinalizeView)



class PSBTFinalizeView(View):
    """
    """
    APPROVE_PSBT = ButtonOption("Approve transaction")


    @staticmethod
    def _locktime_text(psbt_parser: PSBTParser) -> str:
        """
        A one-line, human-readable nLockTime for the approval screen, or None
        when no locktime is actually in force.

        nLockTime comes in two encodings and only one of them was ever visible.
        A timestamp locktime is compared against the clock and warned about; a
        block-height locktime was not checked at all, so an attacker who wanted a
        long lock simply used the height form and nothing was shown. Both forms
        delay confirmation identically, so both are stated here.

        Heights are converted to an approximate date rather than displayed raw:
        "locked until block 1,000,000" is not something a user can act on without
        knowing the current tip, which the device does not have. The conversion
        anchors on Controller.RELEASE_BLOCK_HEIGHT and assumes 10-minute blocks.

        This states rather than judges. The device has no RTC, so it cannot tell
        whether a date is in the future, and a stale anchor means the estimate can
        drift. A user making a payment today can tell that "~Mar 2031" is wrong;
        a heuristic with no trustworthy clock cannot.
        """
        from seedsigner.controller import Controller
        from seedsigner.models.psbt_parser import LOCKTIME_TIMESTAMP_THRESHOLD

        if psbt_parser is None or not psbt_parser.locktime_is_enforced:
            # Consensus ignores nLockTime unless some input is non-final.
            return None

        locktime = psbt_parser.locktime
        if not locktime:
            return None

        if locktime >= LOCKTIME_TIMESTAMP_THRESHOLD:
            # Already a unix timestamp; no estimation needed.
            when = time.gmtime(locktime)
            exact = True
        else:
            estimated = (
                Controller.RELEASE_BLOCK_TIME
                + (locktime - Controller.RELEASE_BLOCK_HEIGHT) * Controller.SECONDS_PER_BLOCK
            )
            if estimated <= 0:
                return None
            when = time.gmtime(estimated)
            exact = False

        stamp = time.strftime("%b %Y", when)
        if exact:
            # TRANSLATOR_NOTE: Inserts a month and year, e.g. "Locked until Mar 2031"
            return _("Locked until {}").format(stamp)
        # TRANSLATOR_NOTE: Inserts an approximate month and year derived from a
        # block height, e.g. "Locked until ~Mar 2031"
        return _("Locked until ~{}").format(stamp)


    def run(self):
        from embit.psbt import PSBT
        from seedsigner.gui.screens.psbt_screens import PSBTFinalizeScreen
        from seedsigner.models.wif import WIFKey
        from embit.finalizer import finalize_psbt

        psbt_parser: PSBTParser = self.controller.psbt_parser
        psbt: PSBT = self.controller.psbt

        if psbt is None:
            # Should not be able to get here
            return Destination(MainMenuView)

        if not self.controller.psbt_sign_with_satochip and psbt_parser is None:
            return Destination(MainMenuView)

        if psbt_parser is not None and key_path_review_policy(psbt_parser, self.settings):
            # The overview routes here only once this is settled; never sign past it.
            return Destination(PSBTMultisigKeyPathsView, clear_history=True)

        selected_menu_num = self.run_screen(
            PSBTFinalizeScreen,
            button_data=[self.APPROVE_PSBT],
            # Informational, so it never blocked the flow and was therefore never
            # shown at all. State it on the approval screen instead.
            is_rbf=(psbt_parser is not None
                    and RiskWarning.RBF in psbt_parser.risk_warnings),
            locktime_text=self._locktime_text(psbt_parser),
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        sig_cnt = PSBTParser.sig_count(psbt)
        logger.info(
            "PSBTFinalize: approve selected; signer_mode=%s initial_sig_count=%d inputs=%d",
            "card" if self.controller.psbt_sign_with_satochip else "seed",
            sig_cnt,
            len(getattr(psbt, "inputs", []) or []),
        )

        connector = None
        if self.controller.psbt_sign_with_satochip:
            from seedsigner.helpers import seedkeeper_utils
            connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satochip"])
            if not connector:
                logger.info("PSBTFinalize: card connector init failed; returning to finalize screen")
                return Destination(PSBTFinalizeView)
            logger.info(
                "PSBTFinalize: card connector ready backend=%s card_type=%s uid=%s",
                "keycard" if getattr(connector, "is_keycard_backend", False) else "pysatochip",
                getattr(connector, "card_type", "unknown"),
                getattr(connector, "UID_SHA1", "unknown"),
            )

        from seedsigner.gui.screens.screen import LoadingScreenThread
        loading = LoadingScreenThread(text=_("Signing PSBT..."))
        loading.start()
        try:
            sign_result = None
            if self.controller.psbt_sign_with_satochip:
                is_keycard = getattr(connector, "is_keycard_backend", False)
                # Track retry state on the controller so we can increase timeout across retries
                retry_timeout = getattr(self.controller, "_psbt_sign_retry_timeout", None)
                if is_keycard:
                    from seedsigner.helpers.keycard_signer import sign_psbt_with_keycard
                    sign_result = sign_psbt_with_keycard(psbt, connector, timeout=retry_timeout)
                else:
                    from seedsigner.helpers.satochip_signer import sign_psbt_with_satochip
                    sign_result = sign_psbt_with_satochip(psbt, connector, timeout=retry_timeout)
                added = sign_result.signed_count
                logger.info(
                    "PSBTFinalize: card signer reported signed=%d timed_out=%s",
                    added, sign_result.timed_out,
                )
            else:
                psbt.sign_with(psbt_parser.root)
            if isinstance(self.controller.psbt_seed, WIFKey):
                tx = finalize_psbt(psbt)
                self.controller.signed_tx_hex = tx.serialize().hex() if tx else None
                logger.info(
                    "PSBTFinalize: WIF finalize result tx_present=%s hex_len=%s",
                    tx is not None,
                    len(self.controller.signed_tx_hex) if self.controller.signed_tx_hex else 0,
                )
            else:
                self.controller.signed_tx_hex = None

            trimmed_psbt = PSBTParser.trim(psbt)
            trimmed_sig_cnt = PSBTParser.sig_count(trimmed_psbt)
            logger.info(
                "PSBTFinalize: post-sign trimmed_sig_count=%d delta=%d",
                trimmed_sig_cnt,
                trimmed_sig_cnt - sig_cnt,
            )

            try:
                tx_preview = finalize_psbt(trimmed_psbt)
                logger.info(
                    "PSBTFinalize: finalize_psbt(trimmed) tx_present=%s",
                    tx_preview is not None,
                )
            except Exception as e:
                logger.info("PSBTFinalize: finalize_psbt(trimmed) raised=%s", e)
        except Exception:
            if self.controller.psbt_sign_with_satochip:
                logger.exception("Failed to sign PSBT with Satochip")
                return Destination(PSBTFinalizeView)
            raise
        finally:
            loading.stop()

        if sig_cnt == PSBTParser.sig_count(trimmed_psbt):
            logger.info(
                "PSBTFinalize: no new signatures detected; routing=%s",
                "PSBTFinalizeView" if self.controller.psbt_sign_with_satochip else "PSBTSigningErrorView",
            )
            # Clean up retry state regardless of path taken
            if hasattr(self.controller, "_psbt_sign_retry_timeout"):
                delattr(self.controller, "_psbt_sign_retry_timeout")

            if self.controller.psbt_sign_with_satochip:
                # If a timeout occurred during signing, offer to retry with higher timeout
                if sign_result and sign_result.timed_out:
                    is_keycard = getattr(connector, "is_keycard_backend", False)
                    current_timeout = (
                        self.settings.get_value(SettingsConstants.SETTING__KEYCARD_SIGN_TIMEOUT)
                        if is_keycard
                        else self.settings.get_value(SettingsConstants.SETTING__SATOCHIP_SIGN_TIMEOUT)
                    )
                    card_label = "Keycard" if is_keycard else "Satochip"

                    selected = self.run_screen(
                        WarningScreen,
                        title=_("Signing Timeout"),
                        status_headline=None,
                        text=(
                            f"{card_label} signing timed out at {current_timeout}s.\n\n"
                            "Retry with a higher timeout?"
                        ),
                        button_data=[ButtonOption("Retry (higher timeout)"), ButtonOption("Cancel")],
                    )

                    if selected == 0:
                        # Increase timeout by one step and retry
                        new_timeout = current_timeout + 0.75
                        self.controller._psbt_sign_retry_timeout = new_timeout
                        logger.info(
                            "PSBTFinalize: user chose to retry with timeout=%.2fs", new_timeout
                        )
                        return Destination(PSBTFinalizeView)

                return Destination(PSBTFinalizeView)
            return Destination(PSBTSigningErrorView)

        logger.info("PSBTFinalize: signatures added; routing=PSBTSignedQRDisplayView")
        self.controller.psbt = trimmed_psbt
        self.controller.psbt_sign_with_satochip = False
        return Destination(PSBTSignedQRDisplayView)



class PSBTSignedQRDisplayView(View):
    def run(self):
        from seedsigner.models.encode_qr import UrPsbtQrEncoder, GenericStringEncoder
        from seedsigner.models.wif import WIFKey
        from seedsigner.gui.screens.screen import LoadingScreenThread

        save_path = getattr(self.controller, "psbt_microsd_save_path", None)
        if save_path:
            signed_path = save_path.with_name(save_path.name + ".signed")
            try:
                signed_path.parent.mkdir(parents=True, exist_ok=True)
                signed_path.write_bytes(self.controller.psbt.serialize())
                try:
                    display_path = str(signed_path.relative_to(MicroSD.get_microsd_dir()))
                except ValueError:
                    display_path = signed_path.name
                self.run_screen(
                    LargeIconStatusScreen,
                    title=_("Success"),
                    status_headline=None,
                    text=_("Saved as {}.").format(display_path),
                    show_back_button=False,
                    button_data=[ButtonOption(_("Continue"))],
                )
            except Exception as e:
                logger.exception("Failed to save signed PSBT", exc_info=e)
                self.run_screen(
                    WarningScreen,
                    title=_("Error"),
                    status_headline=None,
                    text=_("Failed to save PSBT: {}").format(str(e)),
                    show_back_button=False,
                    button_data=[ButtonOption(_("OK"))],
                )
            finally:
                self.controller.psbt_microsd_save_path = None
                self.controller.psbt_from_microsd = False
                self.controller.psbt_microsd_seed_warning_shown = False

        if isinstance(self.controller.psbt_seed, WIFKey) and getattr(self.controller, "signed_tx_hex", None):
            qr_encoder = GenericStringEncoder(self.controller.signed_tx_hex)
        else:
            loading = LoadingScreenThread(text=_("Encoding PSBT..."))
            loading.start()
            try:
                qr_encoder = UrPsbtQrEncoder(
                    psbt=self.controller.psbt,
                    qr_density=self.settings.get_value(SettingsConstants.SETTING__QR_DENSITY),
                )
            finally:
                loading.stop()

        self.run_screen(QRDisplayScreen, qr_encoder=qr_encoder)

        # We're done with this PSBT. Route back to MainMenuView which always
        #   clears all ephemeral data (except in-memory seeds).
        return Destination(MainMenuView, clear_history=True)



class PSBTSigningErrorView(View):
    SELECT_DIFF_SEED = ButtonOption("Select different seed")
    
    def run(self):
        psbt_parser: PSBTParser = self.controller.psbt_parser
        if not psbt_parser:
            # Should not be able to get here
            return Destination(MainMenuView)

        # Just a WarningScreen here; only use DireWarningScreen for true security risks.
        selected_menu_num = self.run_screen(
            WarningScreen,
            title=_("Transaction Error"),
            status_icon_name=SeedSignerIconConstants.WARNING,
            status_headline=_("Signing Failed"),
            text=_("Signing with this seed did not add a valid signature."),
            button_data=[self.SELECT_DIFF_SEED]
        )

        if selected_menu_num == 0:
            # clear seed selected for psbt signing since it did not add a valid signature
            self.controller.psbt_seed = None
            return Destination(PSBTSelectSeedView, clear_history=True)

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
