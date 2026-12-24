"""
Tools > "Seed typo recovery (BTCRecover)" -- a demo tool.

A 12- or 24-word BIP39 mnemonic with one mistyped word still passes the 4-bit
(12 words) checksum 1 time in 16, and then silently restores a different, empty
wallet. Given the mistyped mnemonic and one address from the real wallet, this
flow runs BTCRecover (bundled by SeedSigner OS) to find the intended mnemonic.

Flow:
    Intro -> mnemonic length -> SeedMnemonicEntryView(is_typo_recovery=True)
    (no checksum check) -> scan an address QR -> run BTCRecover -> result.

What BTCRecover checks:
    * BIP39 wallets only, 10 addresses deep (receive and change);
    * the derivation path(s) whose script type matches the scanned address,
      from BTCRecover's standard BTC path list;
    * the first two phases of a default seedrecover.py run (for BIP39: up to
      two small mistakes -- swapped or similar-looking words -- and then one
      word replaced by any other word).

Nothing touches the network or the disk; the mnemonic only lives in memory and
reaches the BTCRecover child process over a pipe.
"""
import logging
from gettext import gettext as _

from seedsigner.gui.components import SeedSignerIconConstants
from seedsigner.gui.screens import RET_CODE__BACK_BUTTON, ButtonListScreen, LargeIconStatusScreen, WarningScreen
from seedsigner.gui.screens.screen import ButtonOption
from seedsigner.helpers import btcrecover_typo
from seedsigner.helpers.l10n import mark_for_translation as _mft
from seedsigner.models.settings_definition import SettingsConstants

from .scan_views import ScanAddressView
from .view import BackStackView, Destination, ErrorView, MainMenuView, View

logger = logging.getLogger(__name__)


class ToolsSeedTypoRecoveryIntroView(View):
    def run(self):
        selected_menu_num = self.run_screen(
            WarningScreen,
            title=_("Seed typo recovery"),
            status_headline=_("Demo tool"),
            text=_("Enter a seed that may have one wrong word, then scan an address from the real wallet. BTCRecover searches offline."),
            button_data=[ButtonOption("Continue")],
        )
        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)
        return Destination(ToolsSeedTypoRecoveryNumWordsView)



class ToolsSeedTypoRecoveryNumWordsView(View):
    TWELVE = ButtonOption("12 words", return_data=12)
    TWENTY_FOUR = ButtonOption("24 words", return_data=24)

    def run(self):
        button_data = [self.TWELVE, self.TWENTY_FOUR]
        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Mnemonic Length"),
            is_bottom_list=True,
            is_button_text_centered=True,
            button_data=button_data,
        )
        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        self.controller.storage.init_pending_mnemonic(button_data[selected_menu_num].return_data)

        from .seed_views import SeedMnemonicEntryView
        return Destination(SeedMnemonicEntryView, view_args=dict(is_typo_recovery=True))



class ToolsSeedTypoRecoveryScanAddressView(ScanAddressView):
    """Reached from SeedMnemonicEntryView once every word is entered."""
    instructions_text = _mft("Scan an address from the wallet")

    def run(self):
        destination = super().run()

        from .seed_views import AddressVerificationStartView
        if destination is None or destination.View_cls != AddressVerificationStartView:
            # Back button, scanner unavailable or wrong QR type: keep ScanView's handling.
            return destination

        address = self.decoder.get_address()
        (_script_type, network) = self.decoder.get_address_type()
        if network != SettingsConstants.MAINNET:
            return Destination(ErrorView, view_args=dict(
                title=_("Error"),
                status_headline=_("Mainnet only"),
                text=_("This demo only checks mainnet Bitcoin addresses."),
                button_text=_("Back"),
                next_destination=Destination(BackStackView, skip_current_view=True),
            ))

        return Destination(
            ToolsSeedTypoRecoveryRunView,
            view_args=dict(address=address),
            skip_current_view=True,
        )



class ToolsSeedTypoRecoveryRunView(View):
    # Swappable in tests.
    job_cls = btcrecover_typo.TypoRecoveryJob

    def __init__(self, address: str):
        super().__init__()
        self.address = address


    def run(self):
        from seedsigner.gui.screens.tools_screens import ToolsSeedTypoRecoveryRunningScreen

        mnemonic = self.controller.storage.pending_mnemonic
        if not mnemonic or None in mnemonic:
            return Destination(MainMenuView, clear_history=True)

        language = self.settings.get_value(SettingsConstants.SETTING__WORDLIST_LANGUAGE)
        job = self.job_cls(mnemonic, self.address, language=language)
        try:
            job.start()
            ret = self.run_screen(ToolsSeedTypoRecoveryRunningScreen, job=job)
        except Exception as e:
            logger.exception("BTCRecover typo recovery failed to run")
            job.cancel()
            return Destination(
                ToolsSeedTypoRecoveryResultView,
                view_args=dict(status=btcrecover_typo.STATUS_ERROR, message=str(e)),
                skip_current_view=True,
            )

        if ret == RET_CODE__BACK_BUTTON:
            job.cancel()
            return Destination(BackStackView)

        snapshot = job.snapshot()
        return Destination(
            ToolsSeedTypoRecoveryResultView,
            view_args=dict(
                status=snapshot.status,
                recovered_mnemonic=snapshot.mnemonic,
                message=snapshot.message,
                elapsed=snapshot.elapsed,
            ),
            skip_current_view=True,
        )



class ToolsSeedTypoRecoveryResultView(View):
    LOAD = ButtonOption("Load this seed")
    EDIT = ButtonOption("Edit words")
    DONE = ButtonOption("Done")

    def __init__(self, status: str, recovered_mnemonic: list[str] = None, message: str = "", elapsed: float = 0.0):
        super().__init__()
        self.status = status
        self.recovered_mnemonic = recovered_mnemonic
        self.message = message
        self.elapsed = elapsed


    def run(self):
        original = self.controller.storage.pending_mnemonic
        minutes, seconds = divmod(int(self.elapsed or 0), 60)
        elapsed_text = _("Took {}m {}s").format(minutes, seconds)

        if self.status == btcrecover_typo.STATUS_FOUND and self.recovered_mnemonic:
            changes = btcrecover_typo.describe_changes(original, self.recovered_mnemonic)
            button_data = [self.LOAD, self.DONE]
            selected_menu_num = self.run_screen(
                LargeIconStatusScreen,
                title=_("Seed found"),
                status_headline=_("Corrected word(s):"),
                text="\n".join(changes or [_("(word order changed)")]) + "\n" + elapsed_text,
                button_data=button_data,
                show_back_button=False,
            )
            if button_data[selected_menu_num] == self.LOAD:
                # Hand the corrected words to the normal seed-loading flow (in memory only).
                for i, word in enumerate(self.recovered_mnemonic):
                    self.controller.storage.update_pending_mnemonic(word, i)
                from .seed_views import SeedFinalizeView, SeedMnemonicInvalidView
                from seedsigner.models.seed import InvalidSeedException
                try:
                    self.controller.storage.convert_pending_mnemonic_to_pending_seed(wordlist_language_code=self.settings.get_value(SettingsConstants.SETTING__WORDLIST_LANGUAGE))
                except InvalidSeedException:
                    return Destination(SeedMnemonicInvalidView)
                return Destination(SeedFinalizeView, clear_history=True)

            self.controller.storage.discard_pending_mnemonic()
            return Destination(MainMenuView, clear_history=True)

        if self.status == btcrecover_typo.STATUS_NOT_FOUND:
            title = _("Not found")
            headline = _("No single-typo match")
            phases = ",".join(str(p) for p in btcrecover_typo.PHASES)
            text = _("Checked BTCRecover phase(s) {}, {} addresses deep.").format(phases, btcrecover_typo.ADDR_LIMIT) + "\n" + elapsed_text
            icon = SeedSignerIconConstants.WARNING
        else:
            title = _("Error")
            headline = _("BTCRecover failed")
            text = self.message or _("Unknown error")
            icon = SeedSignerIconConstants.ERROR

        button_data = [self.EDIT, self.DONE]
        selected_menu_num = self.run_screen(
            WarningScreen,
            title=title,
            status_icon_name=icon,
            status_headline=headline,
            text=text,
            button_data=button_data,
            show_back_button=False,
        )
        if button_data[selected_menu_num] == self.EDIT:
            from .seed_views import SeedMnemonicEntryView
            return Destination(SeedMnemonicEntryView, view_args=dict(cur_word_index=0, is_typo_recovery=True))

        self.controller.storage.discard_pending_mnemonic()
        return Destination(MainMenuView, clear_history=True)
