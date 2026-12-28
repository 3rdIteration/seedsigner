"""****************************************************************************
    Smartcard Views
****************************************************************************"""
import base64
import binascii
from binascii import hexlify, unhexlify
import hashlib
import hmac
import json
import logging
import os
import platform
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from embit.bip32 import HDKey
from embit.descriptor import Descriptor
from embit import ec, script, networks
from gettext import gettext as _

from seedsigner.helpers.l10n import mark_for_translation as _mft
from seedsigner.gui.components import (
    FontAwesomeIconConstants,
    GUIConstants,
    SeedSignerIconConstants,
)
from seedsigner.gui.screens import (
    RET_CODE__BACK_BUTTON,
    ButtonListScreen,
    DireWarningScreen,
    LargeIconStatusScreen,
    WarningScreen,
    ErrorScreen,
    seed_screens,
)
from seedsigner.gui.screens.tools_screens import (
    ToolsTextQRTextEntryScreen,
    ToolsTextQRReviewTextScreen,
)
from seedsigner.gui.screens.screen import ButtonOption, ButtonOptionWithoutTranslation
from seedsigner.hardware.microsd import MicroSD
from seedsigner.helpers import embit_utils, ndef_helper, satodime_coins, seedkeeper_utils
from seedsigner.helpers.satochip_signer import (
    _call_with_timeout,
    _get_extended_key,
    format_path_string,
    normalize_signature_der,
)
from seedsigner.helpers.iso7816 import format_sw_error
from seedsigner.helpers.seedsigner_os import read_diy_mount_status
from seedsigner.models.encode_qr import BaseSimpleAnimatedQREncoder
from seedsigner.models.seed import InvalidSeedException, Seed, XprvSeed
from seedsigner.models.settings_definition import SettingsConstants

logger = logging.getLogger(__name__)

try:
    from pysatochip.CardConnector import CardConnector, UnexpectedSW12Error
    from pysatochip.JCconstants import (
        SEEDKEEPER_DIC_TYPE,
        SEEDKEEPER_DIC_ORIGIN,
        SEEDKEEPER_DIC_EXPORT_RIGHTS,
        BIP39_WORDLIST_DIC,
    )
except ImportError as e:
    # Never swallow this silently: with pysatochip absent (or an import
    # inside this block wrong) every name above stays unbound and views
    # would die later with a NameError instead of a clear log line.
    logger.warning("pysatochip import failed; smartcard views degraded: %s", e)

from .view import View, Destination, BackStackView, MainMenuView
from .seed_views import (
    AccountNumberView,
    MultisigWalletDescriptorView,
    SeedElectrumMnemonicStartView,
    SeedExportXpubVerifyAddressView,
    SeedFinalizeView,
    SeedKeeperSelectView,
    SeedSlip39MnemonicStartView,
)


def _applet_card_filter(card_filter, allowed):
    """Resolve the effective init_satochip card filter for a shared view.

    ``card_filter`` is the applet(s) the calling menu wants (e.g. ["satochip"]);
    ``allowed`` is the set of card types the particular function supports. When a
    caller passes nothing we fall back to every allowed type (previously driven by
    the removed Device Filter). Intersecting keeps an unsupported pairing from ever
    reaching the connector.
    """
    requested = card_filter or allowed
    return [c for c in requested if c in allowed]


class ToolsSmartcardMenuView(View):
    SATOCHIP = ButtonOption("Satochip Functions")
    KEYCARD = ButtonOption("KeyCard Functions")
    SEEDKEEPER = ButtonOption("SeedKeeper Functions")
    SATODIME = ButtonOption("Satodime Functions")
    SPECTER_DIY = ButtonOption("Specter-DIY Functions")
    Satochip_DIY = ButtonOption("DIY Tools")

    def run(self):
        button_data = [self.SEEDKEEPER]
        satochip_enabled = (
            self.settings.get_value(SettingsConstants.SETTING__SATOCHIP_SUPPORT)
            == SettingsConstants.OPTION__ENABLED
        )
        keycard_enabled = (
            self.settings.get_value(SettingsConstants.SETTING__KEYCARD_SUPPORT)
            == SettingsConstants.OPTION__ENABLED
        )
        specter_diy_enabled = (
            self.settings.get_value(SettingsConstants.SETTING__SPECTER_DIY_SUPPORT)
            == SettingsConstants.OPTION__ENABLED
        )
        if satochip_enabled:
            button_data.append(self.SATOCHIP)
        if keycard_enabled:
            button_data.append(self.KEYCARD)
        button_data.append(self.SATODIME)
        if specter_diy_enabled:
            button_data.append(self.SPECTER_DIY)
        button_data.append(self.Satochip_DIY)

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Smartcard Tools"),
            is_button_text_centered=False,
            button_data=button_data
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.SATOCHIP:
            # Satochip menu forces pysatochip backend
            self.controller.smartcard_backend_preference = "pysatochip"
            return Destination(ToolsSatochipView)

        elif button_data[selected_menu_num] == self.KEYCARD:
            self.controller.smartcard_backend_preference = "keycard"
            return Destination(ToolsKeycardView)

        elif button_data[selected_menu_num] == self.SEEDKEEPER:
            # SeedKeeper is pysatochip-only (not supported by keycard backend)
            self.controller.smartcard_backend_preference = "pysatochip"
            return Destination(ToolsSeedkeeperView)

        elif button_data[selected_menu_num] == self.SATODIME:
            # Satodime is pysatochip-only (satodime_* APDUs are not keycard)
            self.controller.smartcard_backend_preference = "pysatochip"
            return Destination(ToolsSatodimeView)

        elif button_data[selected_menu_num] == self.SPECTER_DIY:
            return Destination(ToolsSpecterDIYView)

        elif button_data[selected_menu_num] == self.Satochip_DIY:
            # Satochip-DIY is pysatochip-only
            self.controller.smartcard_backend_preference = "pysatochip"
            return Destination(ToolsSatochipDIYView)


class ToolsCommonNdefView(View):
    VIEW_NDEF = ButtonOption("View NDEF")
    SET_SEEDKEEPER_NDEF = ButtonOption("Use Seedkeeper App Link")
    CLEAR_NDEF = ButtonOption("Clear NDEF")
    SET_CUSTOM_NDEF = ButtonOption("Set Custom NDEF")
    SAVE_NDEF_TO_SEEDKEEPER = ButtonOption("Save NDEF to SeedKeeper")
    LOAD_NDEF_FROM_SEEDKEEPER = ButtonOption("Load NDEF from SeedKeeper")

    _SEEDKEEPER_APP_NDEF_HEX = (
        "0029d40f17616e64726f69642e636f6d3a706b676f72672e7361746f636869702e736565646b6565706572"
    )
    _EMPTY_NDEF_HEX = "0003D00000"

    # NDEF Record type options
    RECORD_TYPE_TEXT = ButtonOption("Text Record")
    RECORD_TYPE_URI = ButtonOption("URI Record")
    RECORD_TYPE_ANDROID_APP = ButtonOption("Android App Launch")
    RECORD_TYPE_HEX = ButtonOption("Custom (HEX)")

    def __init__(self, card_filter=None):
        super().__init__()
        self.card_filter = card_filter

    @staticmethod
    def _extract_ndef_payload(ndef_bytes: bytes) -> bytes:
        """Accept either raw payload or 2-byte length-prefixed NDEF and return payload bytes."""
        if not ndef_bytes:
            return b""

        if len(ndef_bytes) >= 2:
            declared_len = (ndef_bytes[0] << 8) | ndef_bytes[1]
            if declared_len == len(ndef_bytes) - 2:
                return ndef_bytes[2:]

        return ndef_bytes

    @staticmethod
    def _to_card_ndef_bytes(ndef_bytes: bytes) -> bytes:
        """Card APDU expects NDEF bytes with a 2-byte big-endian length prefix."""
        payload = ToolsCommonNdefView._extract_ndef_payload(ndef_bytes)
        return len(payload).to_bytes(2, "big") + payload

    def run(self):
        allowed = ["seedkeeper", "satodime"]
        card_filter = _applet_card_filter(self.card_filter, allowed)

        connector = seedkeeper_utils.init_satochip(
            self,
            init_card_filter=card_filter,
            require_pin=True,
        )
        if not connector:
            return Destination(BackStackView)

        while True:
            button_data = [
                self.VIEW_NDEF,
                self.SET_SEEDKEEPER_NDEF,
                self.CLEAR_NDEF,
                self.SET_CUSTOM_NDEF,
                self.SAVE_NDEF_TO_SEEDKEEPER,
                self.LOAD_NDEF_FROM_SEEDKEEPER,
            ]

            selected_menu_num = self.run_screen(
                ButtonListScreen,
                title=_("NDEF Configuration"),
                is_button_text_centered=False,
                button_data=button_data,
                show_back_button=True,
            )

            if selected_menu_num == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)

            selected = button_data[selected_menu_num]

            if selected == self.VIEW_NDEF:
                return self._view_ndef(connector)

            if selected == self.SET_SEEDKEEPER_NDEF:
                return self._set_ndef(connector, self._SEEDKEEPER_APP_NDEF_HEX, _("Seedkeeper app link set"))

            if selected == self.CLEAR_NDEF:
                return self._set_ndef(connector, self._EMPTY_NDEF_HEX, _("NDEF cleared"))

            if selected == self.SET_CUSTOM_NDEF:
                return self._set_custom_ndef_flow(connector)
            
            if selected == self.SAVE_NDEF_TO_SEEDKEEPER:
                return self._save_ndef_to_seedkeeper(connector)
            
            if selected == self.LOAD_NDEF_FROM_SEEDKEEPER:
                return self._load_ndef_from_seedkeeper(connector)

    def _set_custom_ndef_flow(self, connector):
        """Handle the flow for setting custom NDEF records."""
        while True:
            button_data = [
                self.RECORD_TYPE_TEXT,
                self.RECORD_TYPE_URI,
                self.RECORD_TYPE_ANDROID_APP,
                self.RECORD_TYPE_HEX,
            ]

            selected_menu_num = self.run_screen(
                ButtonListScreen,
                title=_("NDEF Record Type"),
                is_button_text_centered=False,
                button_data=button_data,
                show_back_button=True,
            )

            if selected_menu_num == RET_CODE__BACK_BUTTON:
                return Destination(self.__class__)

            selected = button_data[selected_menu_num]

            if selected == self.RECORD_TYPE_TEXT:
                return self._create_text_record(connector)

            elif selected == self.RECORD_TYPE_URI:
                return self._create_uri_record(connector)

            elif selected == self.RECORD_TYPE_ANDROID_APP:
                return self._create_android_app_record(connector)

            elif selected == self.RECORD_TYPE_HEX:
                return self._set_ndef_hex(connector)

    def _create_text_record(self, connector):
        """Create and set a Text NDEF record."""
        # Get text content
        ret = seed_screens.SeedAddPassphraseScreen(title=_("Enter Text")).display()
        if isinstance(ret, dict) and "is_back_button" in ret:
            return Destination(self.__class__)

        text = ret.get("passphrase", "").strip()
        if not text:
            self.run_screen(
                WarningScreen,
                title=_("Invalid Text"),
                status_headline=None,
                text=_("Text cannot be empty"),
                show_back_button=True,
            )
            return Destination(self.__class__)

        # Get language (optional, default to "en")
        ret = seed_screens.SeedAddPassphraseScreen(title=_("Language Code (e.g., en)")).display()
        if isinstance(ret, dict) and "is_back_button" in ret:
            language = "en"
        else:
            language = ret.get("passphrase", "en").strip() or "en"

        try:
            ndef_bytes = ndef_helper.create_text_record(text, language)
            ndef_hex = ndef_bytes.hex().upper()
            return self._set_ndef(connector, ndef_hex, _("Text record set"))
        except Exception as e:
            self.run_screen(
                WarningScreen,
                title=_("Failed to Create Record"),
                status_headline=None,
                text=str(e)[:100],
                show_back_button=True,
            )
            return Destination(self.__class__)

    def _create_uri_record(self, connector):
        """Create and set a URI NDEF record."""
        # Get URI
        ret = seed_screens.SeedAddPassphraseScreen(title=_("Enter URI")).display()
        if isinstance(ret, dict) and "is_back_button" in ret:
            return Destination(self.__class__)

        uri = ret.get("passphrase", "").strip()
        if not uri:
            self.run_screen(
                WarningScreen,
                title=_("Invalid URI"),
                status_headline=None,
                text=_("URI cannot be empty"),
                show_back_button=True,
            )
            return Destination(self.__class__)

        try:
            ndef_bytes = ndef_helper.create_uri_record(uri)
            ndef_hex = ndef_bytes.hex().upper()
            return self._set_ndef(connector, ndef_hex, _("URI record set"))
        except Exception as e:
            self.run_screen(
                WarningScreen,
                title=_("Failed to Create Record"),
                status_headline=None,
                text=str(e)[:100],
                show_back_button=True,
            )
            return Destination(self.__class__)

    def _create_android_app_record(self, connector):
        """Create and set an Android App Launch NDEF record."""
        # Get package name
        ret = seed_screens.SeedAddPassphraseScreen(title=_("Android Package Name")).display()
        if isinstance(ret, dict) and "is_back_button" in ret:
            return Destination(self.__class__)

        package_name = ret.get("passphrase", "").strip()
        if not package_name:
            self.run_screen(
                WarningScreen,
                title=_("Invalid Package"),
                status_headline=None,
                text=_("Package name cannot be empty"),
                show_back_button=True,
            )
            return Destination(self.__class__)

        try:
            ndef_bytes = ndef_helper.create_android_app_record(package_name)
            ndef_hex = ndef_bytes.hex().upper()
            return self._set_ndef(connector, ndef_hex, _("Android app record set"))
        except Exception as e:
            self.run_screen(
                WarningScreen,
                title=_("Failed to Create Record"),
                status_headline=None,
                text=str(e)[:100],
                show_back_button=True,
            )
            return Destination(self.__class__)

    def _set_ndef_hex(self, connector):
        """Set NDEF from raw hex input."""
        ret = seed_screens.SeedAddPassphraseScreen(title=_("NDEF HEX")).display()
        if isinstance(ret, dict) and "is_back_button" in ret:
            return Destination(self.__class__)

        ndef_hex = ret.get("passphrase", "").strip()
        if not ndef_hex:
            self.run_screen(
                WarningScreen,
                title=_("Invalid NDEF"),
                status_headline=None,
                text=_("Hex value required"),
                show_back_button=True,
            )
            return Destination(self.__class__)

        return self._set_ndef(connector, ndef_hex, _("NDEF updated"))

    def _view_ndef(self, connector):
        try:
            card_type = getattr(connector, "card_type", "Unknown")
            
            # Auto-detect card type and use appropriate method
            if card_type == "Satodime":
                # Use card_get_ndef_v2 for Satodime to get policy data
                result = connector.card_get_ndef_v2()
                if len(result) == 5:
                    _unused, sw1, sw2, ndef_bytes, policy_data = result
                else:
                    _unused, sw1, sw2, ndef_bytes = result[:4]
                    policy_data = None
            else:
                # Use card_get_ndef for Seedkeeper
                _unused, sw1, sw2, ndef_bytes = connector.card_get_ndef()
                policy_data = None

            if sw1 != 0x90 or sw2 != 0x00:
                raise RuntimeError(format_sw_error(sw1, sw2))

            ndef_payload = self._extract_ndef_payload(ndef_bytes)
            ndef_hex = ndef_payload.hex().upper() if ndef_payload else "(empty)"

            # First screen: raw hex with explicit decode action.
            selected = self.run_screen(
                ToolsTextQRReviewTextScreen,
                title=_("NDEF HEX"),
                textToEncode=ndef_hex,
                max_lines=6,
                visible_space=False,
                button_data=[ButtonOption("Decode NDEF")],
                show_back_button=True,
            )

            if selected == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)

            try:
                decoded_display = ndef_helper.decode_ndef_for_display(ndef_payload)
            except Exception:
                decoded_display = _("Unable to decode NDEF payload")

            if policy_data and card_type == "Satodime":
                decoded_display = decoded_display + "\n\nPolicy:\n" + str(policy_data)

            # Second screen: decoded record details only.
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Decoded NDEF"),
                status_headline=None,
                text=decoded_display,
                status_icon_size=0,
                show_back_button=True,
            )
            return Destination(BackStackView)
        except Exception as e:
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=str(e)[:100],
                show_back_button=True,
            )
            return Destination(BackStackView)

    def _set_ndef(self, connector, ndef_hex: str, success_text: str):
        try:
            normalized = ndef_hex.replace(" ", "")
            ndef_bytes = bytes.fromhex(normalized)
        except ValueError:
            self.run_screen(
                WarningScreen,
                title=_("Invalid NDEF"),
                status_headline=None,
                text=_("Invalid hex string"),
                show_back_button=True,
            )
            return Destination(BackStackView)

        try:
            card_ndef_bytes = self._to_card_ndef_bytes(ndef_bytes)
            _unused, sw1, sw2 = connector.card_set_ndef(card_ndef_bytes)
            if sw1 != 0x90 or sw2 != 0x00:
                raise RuntimeError(format_sw_error(sw1, sw2))

            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=success_text,
                show_back_button=False,
            )
            return Destination(BackStackView)
        except Exception as e:
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=str(e)[:100],
                show_back_button=True,
            )
            return Destination(BackStackView)

    def _save_ndef_to_seedkeeper(self, connector):
        """Save current NDEF from card to SeedKeeper."""
        from seedsigner.gui.screens.screen import LoadingScreenThread
        
        loading_screen = None
        try:
            # First, get the current NDEF from the card
            card_type = getattr(connector, "card_type", "Unknown")
            
            # Check that we're connected to Seedkeeper
            if card_type != "SeedKeeper":
                self.run_screen(
                    WarningScreen,
                    title=_("Wrong Card"),
                    status_headline=None,
                    text=_("SeedKeeper required to save NDEF"),
                    show_back_button=True,
                )
                return Destination(self.__class__)
            
            if card_type == "Satodime":
                result = connector.card_get_ndef_v2()
                if len(result) == 5:
                    _unused, sw1, sw2, ndef_bytes, policy_data = result
                else:
                    _unused, sw1, sw2, ndef_bytes = result[:4]
            else:
                _unused, sw1, sw2, ndef_bytes = connector.card_get_ndef()
            
            if sw1 != 0x90 or sw2 != 0x00:
                raise RuntimeError(format_sw_error(sw1, sw2))
            
            if not ndef_bytes or len(ndef_bytes) == 0:
                self.run_screen(
                    WarningScreen,
                    title=_("Empty NDEF"),
                    status_headline=None,
                    text=_("No NDEF data to save"),
                    show_back_button=True,
                )
                return Destination(self.__class__)
            
            # Prompt user for a label
            ret = seed_screens.SeedAddPassphraseScreen(
                title=_("Save NDEF Label"),
                is_button_text_centered=True,
            ).display()
            
            if isinstance(ret, dict) and "is_back_button" in ret:
                return Destination(self.__class__)
            
            label = ret.get("passphrase", "NDEF Record").strip()
            if not label:
                label = "NDEF Record"
            
            # Create secret_list for capacity check
            if len(ndef_bytes) <= 255:
                secret_list = [len(ndef_bytes)] + list(ndef_bytes)
            else:
                secret_list = list(len(ndef_bytes).to_bytes(2, "big")) + list(ndef_bytes)
            
            # Create header for capacity check
            header = connector.make_header("Password", "Plaintext export allowed", f"NDEF_{label}")
            secret_dic = {"header": header, "secret_list": secret_list}
            
            # Check capacity before saving
            try:
                fits, required_bytes, free_bytes = seedkeeper_utils.ensure_seedkeeper_capacity(
                    connector, secret_dic
                )
            except Exception as e:
                self.run_screen(
                    WarningScreen,
                    title=_("Error"),
                    status_headline=None,
                    text=str(e)[:100],
                    show_back_button=True,
                )
                return Destination(self.__class__)
            
            if not fits:
                self.run_screen(
                    WarningScreen,
                    title=_("Not Enough Space"),
                    status_headline=None,
                    text=seedkeeper_utils.format_seedkeeper_space_error(required_bytes, free_bytes),
                    show_back_button=True,
                )
                return Destination(self.__class__)
            
            # Save to SeedKeeper
            loading_screen = LoadingScreenThread(text=_("Saving NDEF to\nSeedKeeper") + "\n\n\n\n")
            loading_screen.start()
            
            (sid, fingerprint) = ndef_helper.save_ndef_to_seedkeeper(
                connector, ndef_bytes, label
            )
            
            loading_screen.stop()
            
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("NDEF saved\nID: {}").format(sid),
                show_back_button=False,
            )
            return Destination(self.__class__)
        
        except Exception as e:
            logger.exception("Save NDEF to SeedKeeper failed")
            if loading_screen:
                loading_screen.stop()
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                # 200 rather than 100: the mapped messages below are bounded and
                # the longest (the v1 out-of-space advice) would be cut mid-sentence.
                text=seedkeeper_utils.describe_seedkeeper_error(e, connector)[:200],
                show_back_button=True,
            )
            return Destination(self.__class__)

    def _load_ndef_from_seedkeeper(self, connector):
        """Load NDEF from SeedKeeper and set it on the card."""
        from seedsigner.gui.screens.screen import LoadingScreenThread
        
        loading_screen = None
        try:
            card_type = getattr(connector, "card_type", "Unknown")
            
            # Check that we're connected to Seedkeeper to load from it
            if card_type != "SeedKeeper":
                self.run_screen(
                    WarningScreen,
                    title=_("Wrong Card"),
                    status_headline=None,
                    text=_("Connect to SeedKeeper to load NDEF"),
                    show_back_button=True,
                )
                return Destination(self.__class__)
            
            # Get list of NDEF secrets from SeedKeeper
            loading_screen = LoadingScreenThread(text=_("Reading SeedKeeper\nSecrets") + "\n\n\n\n")
            loading_screen.start()
            
            (response, sw1, sw2, headers) = connector.seedkeeper_list_secrets()
            
            loading_screen.stop()
            loading_screen = None
            
            if sw1 != 0x90 or sw2 != 0x00:
                raise RuntimeError(format_sw_error(sw1, sw2))
            
            # Filter for NDEF_ secrets
            ndef_secrets = [h for h in headers if h.get("label", "").startswith("NDEF_")]
            
            if not ndef_secrets:
                self.run_screen(
                    WarningScreen,
                    title=_("No NDEF Secrets"),
                    status_headline=None,
                    text=_("No NDEF_ prefixed secrets found"),
                    show_back_button=True,
                )
                return Destination(self.__class__)
            
            # Create button list for selection
            button_data = [
                ButtonOptionWithoutTranslation(h.get("label") or _("Secret {}").format(h["id"]))
                for h in ndef_secrets
            ]
            
            selected_num = self.run_screen(
                ButtonListScreen,
                title=_("Select NDEF"),
                is_button_text_centered=False,
                button_data=button_data,
                show_back_button=True,
            )
            
            if selected_num == RET_CODE__BACK_BUTTON:
                return Destination(self.__class__)
            
            selected_secret = ndef_secrets[selected_num]
            secret_id = selected_secret["id"]
            
            # Load the secret
            loading_screen = LoadingScreenThread(text=_("Loading NDEF\nfrom SeedKeeper") + "\n\n\n\n")
            loading_screen.start()
            
            ndef_bytes = ndef_helper.load_ndef_from_seedkeeper(connector, secret_id)
            
            loading_screen.stop()
            loading_screen = None
            
            # Convert to hex and set on card
            ndef_hex = ndef_bytes.hex().upper()
            return self._set_ndef(connector, ndef_hex, _("NDEF loaded and set"))
        
        except Exception as e:
            logger.exception("Load NDEF from SeedKeeper failed")
            if loading_screen:
                loading_screen.stop()
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=str(e)[:100],
                show_back_button=True,
            )
            return Destination(self.__class__)



class ToolsSmartcardInfoView(View):
    def __init__(self, card_filter=None):
        super().__init__()
        self.card_filter = card_filter

    def run(self):

        allowed = ["satochip", "seedkeeper", "satodime"]
        card_filter = _applet_card_filter(self.card_filter, allowed)

        Satochip_Connector = seedkeeper_utils.init_satochip(
            self, init_card_filter=card_filter, require_pin=False
        )

        if not Satochip_Connector:
            return Destination(BackStackView)

        _resp, _sw1, _sw2, status = Satochip_Connector.card_get_status()

        info_lines = []

        card_type = getattr(Satochip_Connector, "card_type", "Unknown")
        info_lines.append(_("Type: {}").format(card_type))

        uid = getattr(Satochip_Connector, "UID_SHA1", None)
        if not seedkeeper_utils.is_usable_uid(uid):
            # Fall back to the raw UID when the derived id is missing or a sentinel;
            # show nothing at all rather than a misleading "da39a3ee..." value.
            uid = None
            uid_raw = getattr(Satochip_Connector, "UID", None)
            if uid_raw:
                uid = bytes(uid_raw).hex()
        if uid:
            info_lines.append(f"UID: {uid}")

        version = f"{status.get('protocol_major_version', 0)}.{status.get('protocol_minor_version', 0)}-" \
                  f"{status.get('applet_major_version', 0)}.{status.get('applet_minor_version', 0)}"
        info_lines.append(_("Version: {}").format(version))

        pin0 = status.get("PIN0_remaining_tries")
        if pin0 is not None:
            info_lines.append(_("Remaining PIN tries: {}").format(pin0))

        setup_done = status.get("setup_done")
        if setup_done is not None:
            # Not "Done": many languages translate that as the verb on a button
            # TRANSLATOR_NOTE: State of a smartcard's initial setup, e.g. "Setup: Completed"
            setup_str = _("Completed") if setup_done else _("Not done")
            if card_type == "Satochip" and "is_seeded" in status:
                setup_str += _(" (seeded)") if status["is_seeded"] else _(" (unseeded)")
            info_lines.append(_("Setup: {}").format(setup_str))

        nfc_policy = status.get("nfc_policy")
        if nfc_policy is not None:
            nfc_map = {0: _("Enabled"), 1: _("Disabled"), 2: _("Blocked")}
            info_lines.append(f"NFC: {nfc_map.get(nfc_policy, str(nfc_policy))}")

        text = "\n".join(info_lines)

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Card Info"),
            status_headline=None,
            text=text,
            status_icon_name="",
            show_back_button=True,
        )

        return Destination(BackStackView)

class ToolsSmartcardGenuineCheckView(View):
    def __init__(self, card_filter=None):
        super().__init__()
        self.card_filter = card_filter

    def run(self):

        allowed = ["satochip", "seedkeeper", "satodime"]
        card_filter = _applet_card_filter(self.card_filter, allowed)

        Satochip_Connector = seedkeeper_utils.init_satochip(
            self, init_card_filter=card_filter
        )

        if not Satochip_Connector:
            return Destination(BackStackView)

        try:
            initial_uid = getattr(Satochip_Connector, "UID_SHA1", None)
            if not seedkeeper_utils.is_usable_uid(initial_uid):
                # init_satochip already re-queried the id; verifying against an empty or
                # sentinel UID would fail with a spurious certificate mismatch.
                self.run_screen(
                    ErrorScreen,
                    title=_("Genuine Check"),
                    status_headline=None,
                    text=_("Cannot identify card.\nRe-present and try again."),
                )
                return Destination(BackStackView)

            is_genuine, _unused, _unused, _unused, txt_error = Satochip_Connector.card_verify_authenticity()

            # Workaround for occasional incorrect UID calculation in pysatochip
            # basically just try to connect again, using the PIN entered on the first attempt
            if not is_genuine or txt_error:
                print("Initial genuine check failed, retrying...")
                temp_pin = self.controller.Satochip_PIN
                try:

                    Satochip_Connector = seedkeeper_utils.init_satochip(
                        self,
                        init_card_filter=card_filter,
                        require_pin=False,
                    )
                    retry_uid = getattr(Satochip_Connector, "UID_SHA1", None)
                    can_retry_authenticity = True
                    if temp_pin and initial_uid == retry_uid:
                        Satochip_Connector.set_pin(0, temp_pin)
                    elif temp_pin:
                        can_retry_authenticity = False
                        txt_error = _("Card changed during retry; re-enter PIN for this card.")

                    if Satochip_Connector and can_retry_authenticity:
                        is_genuine, _unused, _unused, _unused, txt_error = (
                            Satochip_Connector.card_verify_authenticity()
                        )
                except Exception:
                    pass

            if txt_error:
                self.run_screen(
                    ErrorScreen,
                    title=_("Genuine Check"),
                    status_headline=None,
                    text=_("Genuine check failed: {}").format(txt_error),
                )
            elif is_genuine:
                self.run_screen(
                    LargeIconStatusScreen,
                    title=_("Genuine Check"),
                    status_headline=None,
                    text=_("Card is genuine"),
                )
            else:
                self.run_screen(
                    WarningScreen,
                    title=_("Genuine Check"),
                    status_headline=None,
                    text=_("Card is NOT genuine"),
                )
        except Exception as e:
            self.run_screen(
                ErrorScreen,
                title=_("Genuine Check"),
                status_headline=None,
                text=_("Genuine: Error ({})").format(e),
            )

        return Destination(BackStackView)

class ToolsSatochipChangePinView(View):
    def __init__(self, card_filter=None):
        super().__init__()
        self.card_filter = card_filter

    def run(self):

        allowed = ["satochip", "seedkeeper"]
        card_filter = _applet_card_filter(self.card_filter, allowed)

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=card_filter)

        if not Satochip_Connector:
            return Destination(BackStackView)

        new_pin_str = seedkeeper_utils.prompt_for_new_pin(self, _("New PIN"))

        if new_pin_str is None:
            return Destination(BackStackView)

        new_pin = list(new_pin_str.encode('utf8'))
        response, sw1, sw2 = Satochip_Connector.card_change_PIN(0, Satochip_Connector.pin, new_pin)
        if sw1 == 0x90 and sw2 == 0x00:
            logger.info("Success: Pin Changed")
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("PIN Updated"),
                show_back_button=False,
            )
            # Update cached pin
            self.controller.Satochip_PIN = new_pin

        else:
            logger.info("Failure: Pin Change Failed")
            self.run_screen(
                WarningScreen,
                title=_("Invalid PIN"),
                status_headline=None,
                text=_("Invalid PIN entered, select another and try again."),
                show_back_button=True,
            )
        
        return Destination(BackStackView)
    
class ToolsSatochipChangeNFCView(View):
    def __init__(self, card_filter=None):
        super().__init__()
        self.card_filter = card_filter

    def run(self):

        allowed = ["satochip", "seedkeeper"]
        card_filter = _applet_card_filter(self.card_filter, allowed)

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=card_filter)

        if not Satochip_Connector:
            return Destination(BackStackView)

        # Just order the items to match NFC Policy: 0 = NFC_ENABLED, 1 = NFC_DISABLED, 2 = NFC_BLOCKED
        button_data = [ButtonOption("NFC Enabled"), ButtonOption("NFC Disabled"), ButtonOption("NFC Blocked")]

        nfc_policy = self.run_screen(
            ButtonListScreen,
            title=_("NFC Policy"),
            is_button_text_centered=False,
            button_data=button_data,
            show_back_button=True,
        )

        if nfc_policy == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        logger.info("Selected" + str(button_data[nfc_policy]) + " " + str(nfc_policy))    

        if (nfc_policy == 2):
            ret = self.run_screen(
                WarningScreen,
                title=_("Warning"),
                status_headline=None,
                text=_("Once blocked, NFC can only be re-enabled via Factory Reset"),
                show_back_button=True,
            )
            if ret == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)
        
        (response, sw1, sw2) = Satochip_Connector.card_set_nfc_policy(nfc_policy)

        if sw1 == 0x90 and sw2 == 0x00:
            logger.info("Success: NFC Policy Changed")
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("NFC policy applied successfully!"),
                show_back_button=False,
            )
            return Destination(BackStackView)
    
        else:
            error_messages = {
                0x9C48: _("Cannot set the NFC policy through the NFC interface, use contact interface instead"),
                0x9C49: _("Cannot set the NFC policy: NFC interface is BLOCKED, a factory reset is required to reenable NFC!"),
            }

            status_word = (sw1 << 8) | sw2
            failed_string = error_messages.get(status_word, format_sw_error(sw1, sw2))

            logger.info(
                "Failure: NFC Change Failed with status word %s",
                hex(status_word),
            )
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=failed_string,
                show_back_button=True,
            )
        return Destination(BackStackView)

class ToolsSatochipFactoryResetView(View):
    def __init__(self, card_filter=None):
        super().__init__()
        self.card_filter = card_filter

    def run(self):
        resetStatus = False

        ret = self.run_screen(
                DireWarningScreen,
                title=_("Warning"),
                status_headline=None,
                text=_("FACTORY RESET WITHOUT A WORKING BACKUP WILL LEAD TO UNRECOVERABLE LOSS OF FUNDS"),
                show_back_button=True,
            )
        if ret == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        """Initiate the card Factory Reset Process using the legacy or new approach based on card type and version

        factory reset support:
        SeedKeeper: all versions support factory reset
        Satodime: no factory reset support (simply reset all vaults on the card)
        Satochip: factory reset introduced in v0.12-0.4
        
        new version currently only implemented on SeedKeeper v0.2 and higher
        """
        allowed = ["satochip", "seedkeeper"]
        card_filter = _applet_card_filter(self.card_filter, allowed)

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=card_filter, require_pin = False)

        if not Satochip_Connector:
            return Destination(BackStackView)

        if Satochip_Connector.card_type == "SeedKeeper":
            # get version
            (response, sw1, sw2, d) = Satochip_Connector.card_get_status()
            version = d["protocol_version"]
            if (version >= 2):
                print("This SeedKeeper supports factory reset (new version)!")
                resetStatus = self.common_reset_factory_new(Satochip_Connector)
            else: 
                print("This SeedKeeper supports factory reset (legacy)!")
                resetStatus = self.common_reset_factory_legacy(Satochip_Connector)
        
        elif Satochip_Connector.card_type == "Satodime":
            print("Satodime does not support factory reset!")

        elif Satochip_Connector.card_type == "Satochip":
            # get version
            (response, sw1, sw2, d) = Satochip_Connector.card_get_status()
            version = ((d["protocol_major_version"]<<24)
                        + (d["protocol_minor_version"]<<16)
                        + (d["applet_major_version"]<<8)
                        + (d["applet_minor_version"]))
            version_min = (12<<16)+4 # v0.12-0.4
            if (version >= version_min):
                print("This Satochip supports factory reset (legacy)!")
                resetStatus = self.common_reset_factory_legacy(Satochip_Connector) 
            else:
                print("Satochip below version v0.12-0.4 do not support factory reset!")
                ret = self.run_screen(
                    WarningScreen,
                    title=_("Failed"),
                    status_headline=None,
                    text=_("Satochip below version v0.12-0.4 do not support factory reset!"),
                    show_back_button=True,
                )

        else:
            print(f"Unsupported card type: {Satochip_Connector.card_type}")
            ret = self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=_("Unsupported card type: {} (Try again)").format(Satochip_Connector.card_type),
                show_back_button=True,
            )

        if resetStatus:
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("Card Factory Reset"),
                show_back_button=False,
            )
        else:
            ret = self.run_screen(
                WarningScreen,
                title=_("Aborted"),
                status_headline=None,
                text=_("Factory Reset Aborted"),
                show_back_button=True,
            )

        return Destination(BackStackView)
        
    def common_reset_factory_legacy(self, Satochip_Connector):
        from seedsigner.gui.screens.screen import LoadingScreenThread
        """Initiate the Factory Reset Process
        Legacy approach based on sending a specifi APDU a certain number of times
        """    

        resetStatus = False

        print("WARNING: FACTORY RESET WITHOUT A WORKING BACKUP WILL LEAD TO UNRECOVERABLE LOSS OF FUNDS")
        logger.info("In common_reset_factory_legacy")

        # If other smartcard workflows have previously interacted with the
        # connector, it may still have an active connection which interferes
        # with card removal detection during the factory reset sequence. Start
        # from a clean state so that each removal/reinsertion is picked up
        # correctly.
        Satochip_Connector.card_disconnect()

        # Purge all card observers and any lingering PCSC context so that no
        # background task can automatically exchange APDUs with the card when
        # it is reinserted. Any unexpected APDU would reset the legacy counter
        # and prevent the factory reset sequence from completing. This also
        # effectively disables the automatic card monitor for the duration of
        # the legacy reset workflow.
        try:
            # deleteObservers() clears every registered observer on the
            # underlying CardMonitor singleton.  Our previous approach of
            # iterating over a non-existent "observers" attribute left the
            # RemovalObserver active, which continued to automatically talk to
            # the card on reinsertion and prevented the legacy reset counter
            # from decrementing.  Explicitly drop all observers so no
            # background APDUs are sent during the reset workflow.
            Satochip_Connector.cardmonitor.deleteObservers()
        except Exception:
            pass
        try:
            from smartcard import scard
            hresult, hcontext = scard.SCardEstablishContext(scard.SCARD_SCOPE_SYSTEM)
            if hresult == scard.SCARD_S_SUCCESS:
                scard.SCardReleaseContext(hcontext)
        except Exception:
            pass

        # Enter the special factory reset mode only after ensuring we are in a
        # clean, disconnected state.  This prevents any lingering connection
        # from previous smartcard operations from automatically communicating
        # with the card when it is re-inserted, which would otherwise keep the
        # reset counter from decrementing.
        Satochip_Connector.set_mode_factory_reset(True)

        remaining_string = ""
        try:
            while(True):
                self.loading_screen = LoadingScreenThread(text=_("Sending Command"))
                ret = self.run_screen(
                    DireWarningScreen,
                    title=_("Warning"),
                    status_headline=None,
                    text=_("Remove and re-insert the smartcard to continue factory reset.") + remaining_string,
                    show_back_button=True,
                    button_data=[ButtonOption("Card Re-Inserted")]
                )
                if ret == RET_CODE__BACK_BUTTON:
                    return resetStatus
                else:
                    self.loading_screen.start()
                    try:
                        time.sleep(3)  # give some time to initialize reader after card insertion... (Takes a while on Pi0)

                        # Establish a fresh connection to the newly inserted
                        # card.  Since the automatic card monitor is disabled
                        # we must explicitly wait for and connect to the card
                        # ourselves before selecting it.
                        Satochip_Connector.cardservice = (
                            Satochip_Connector.cardrequest.waitforcard()
                        )
                        Satochip_Connector.cardservice.connection.connect()

                        # Manually select the card's applet without using the
                        # higher-level helpers which may issue additional
                        # APDUs such as secure-channel setup. Extra commands
                        # would reset the legacy counter.
                        apdu = [0x00, 0xA4, 0x04, 0x00, len(CardConnector.SATOCHIP_AID)] + CardConnector.SATOCHIP_AID
                        (response, sw1, sw2) = Satochip_Connector.cardservice.connection.transmit(apdu)
                        if not (sw1 == 0x90 and sw2 == 0x00):
                            apdu = [0x00, 0xA4, 0x04, 0x00, len(CardConnector.SEEDKEEPER_AID)] + CardConnector.SEEDKEEPER_AID
                            (response, sw1, sw2) = Satochip_Connector.cardservice.connection.transmit(apdu)
                            if not (sw1 == 0x90 and sw2 == 0x00):
                                raise Exception(_("Card select failed"))

                        # Send the legacy factory-reset signal directly to
                        # avoid any automatic retries or secure-channel
                        # negotiation.
                        apdu_reset = [0xB0, 0xFF, 0x00, 0x00, 0x00]
                        (response, sw1, sw2) = Satochip_Connector.cardservice.connection.transmit(apdu_reset)
                        self.loading_screen.stop()
                    except Exception as e:
                        print("Exception:", str(e))
                        self.loading_screen.stop()
                        self.run_screen(
                            WarningScreen,
                            title=_("Exception"),
                            status_headline=None,
                            text=str(e)[:100],
                            show_back_button=True,
                        )
                        break # Just bail out of the workflow if there was an IO error

                    if sw1 == 0x9c and sw2 == 0x04:
                        print("Factory Reset Failed (setup not done)")
                        self.run_screen(
                            WarningScreen,
                            title=_("Failure"),
                            status_headline=None,
                            text=_("Factory Reset Failed (setup not done)"),
                            show_back_button=True,
                        )
                        #print("In addition to the factory-reset command, you also need to add the '--enablefactoryreset' argument to enable it")
                        break
                    if sw1 == 0x00 and sw2 == 0x00:
                        print("Card not found, retrying...")
                        Satochip_Connector.card_disconnect()
                        remaining_string = "\n" + _("Card not found. Please re-insert and try again.")
                        continue
                    if sw1 == 0xFF and sw2 == 0x00:
                        Satochip_Connector.card_disconnect()
                        print("CARD HAS BEEN RESET TO FACTORY!")
                        resetStatus = True
                        break
                    elif sw1 == 0xFF and sw2 == 0xFF:
                        print("RESET ABORTED: you must remove card after each reset!")
                        self.run_screen(
                            WarningScreen,
                            title=_("Failure"),
                            status_headline=None,
                            text=_("RESET ABORTED: you must remove card after each reset!"),
                            show_back_button=True,
                        )
                        break
                    elif sw1 == 0xFF and sw2 > 0x00:
                        remaining_string = "\n" + _("REMAINING COUNTER: {}").format(sw2)
                        print("Remaining counter: " + str(sw2))
                        print("Please remove and reinsert card, then confirm that you want to continue...")
                        Satochip_Connector.card_disconnect()
                    elif sw1 == 0x6F and sw2 == 0x00:
                        print("The factory reset failed")
                        print("Unknown error" + str(hex(256 * sw1 + sw2)))
                        self.run_screen(
                            WarningScreen,
                            title=_("Failure"),
                            status_headline=None,
                            text=_("Unknown error") + " " + str(hex(256 * sw1 + sw2)),
                            show_back_button=True,
                        )
                        break
                    elif sw1 == 0x6D and sw2 == 0x00:
                        print("The factory reset failed")
                        print("Instruction not supported - error code: " + str(hex(256 * sw1 + sw2)))
                        self.run_screen(
                            WarningScreen,
                            title=_("Failure"),
                            status_headline=None,
                            text=_("Instruction not supported - error code: {}").format(hex(256 * sw1 + sw2)),
                            show_back_button=True,
                        )
                        break
                    else:
                        print("The factory reset has been cancelled")
                        break
        finally:
            # Always reset the mode and disconnect to return the connector to a
            # normal operating state for any subsequent smartcard operations.
            Satochip_Connector.set_mode_factory_reset(False)
            Satochip_Connector.card_disconnect()

            # Re-enable the automatic card monitor for normal operations.
            try:
                Satochip_Connector.cardmonitor.addObserver(
                    Satochip_Connector.cardobserver
                )
            except Exception:
                pass

        return resetStatus

    def common_reset_factory_new(self, Satochip_Connector):
        from pysatochip.CardConnector import IdentityBlockedError, WrongPinError, CardResetToFactoryError
        """Initiate the Factory Reset Process
        New approach where reset to factory is trigerred when PIN and PUK is blocked (the card is basically unusable in this state)
        """ 
        logger.info("In common_reset_factory_new")
        resetStatus = False

        pinRemaining = -1
        ret = self.run_screen(
                DireWarningScreen,
                title=_("Warning"),
                status_headline=None,
                text=_("Are you sure that you want to perform a factory reset?"),
                show_back_button=True,
                button_data=[ButtonOption("Yes")]
            )
        if ret == RET_CODE__BACK_BUTTON:
            return resetStatus
        else:
            doReset = True
        
        # Block PIN
        remaining_string = ""
        while(doReset):
            ret = self.run_screen(
                DireWarningScreen,
                title=_("Factory Reset"),
                status_headline=None,
                text=_("Enter wrong PIN multiple times to continue Factory Reset.") + remaining_string,
                show_back_button=True,
                button_data=[ButtonOption("Continue")],
            )
            if ret == RET_CODE__BACK_BUTTON:
                return resetStatus

            pin = seedkeeper_utils.prompt_for_pin(self, _("Enter PIN"))

            if pin is None:
                return Destination(ToolsSmartcardMenuView)

            try:
                (response, sw1, sw2)= Satochip_Connector.card_verify_PIN(pin)
                if sw1 == 0x90 and sw2 == 0x00:
                    print("You have entered a correct PIN, factory reset is aborted")
                    doReset = False
                    pinRemaining = -1
                    break
            except IdentityBlockedError as ex:
                # PIN blocked, PUK next
                #print(ex)
                print("PIN code is blocked!")
                pinRemaining = 0
                break
            except WrongPinError as ex:
                remaining_string = _("\n{} TRIES REMAINING!").format(ex.pin_left)
                print(ex)
                print(f"pinRemaining: {ex.pin_left}")
            except Exception as ex:
                print(ex)

        # Block PUK
        pukRemaining = -1
        remaining_string = ""
        while(doReset):
            ret = self.run_screen(
                DireWarningScreen,
                title=_("Factory Reset"),
                status_headline=None,
                text=_("Enter wrong PUK to continue Factory Reset.") + remaining_string,
                show_back_button=True,
            )
            if ret == RET_CODE__BACK_BUTTON:
                return resetStatus

            puk = seed_screens.SeedAddPassphraseScreen(
                title=_("Enter PUK"),
                initial_keyboard=seed_screens.SeedAddPassphraseScreen.KEYBOARD__DIGITS_BUTTON_TEXT,
            ).display()

            if "is_back_button" in puk:
                return resetStatus
            
            puk = puk['passphrase']
            
            puk_list = list(puk.encode('utf-8'))
            if len(puk_list)<4:
                print("PUK code too short, factory reset is aborted")
                doReset = False
                break

            try:
                (response, sw1, sw2)= Satochip_Connector.card_unblock_PIN(0, puk_list)
                if sw1 == 0x90 and sw2 == 0x00:
                    print("You have entered a correct PUK, factory reset is aborted, PIN is unblocked")
                    doReset = False
                    pinRemaining = -1
                    pukRemaining = -1
                    break
            except IdentityBlockedError as ex:
                # PUK blocked (Shouldn't happen, as factory reset triggers before this)
                #print(ex)
                print("PUK code is blocked!")
                pukRemaining = 0
                break

            except WrongPinError as ex:
                remaining_string = _("\n{} TRIES REMAINING!").format(ex.pin_left)
                pukRemaining = ex.pin_left
                print(ex)
                print(f"pinRemaining: {ex.pin_left}")

            except CardResetToFactoryError as ex:
                # Card reset to factory
                pinRemaining = -1
                pukRemaining = -1
                print(f"CARD RESET TO FACTORY!")
                resetStatus = True
                break    
            
        return resetStatus

class ToolsSatochipChangeLabelView(View):
    def __init__(self, card_filter=None):
        super().__init__()
        self.card_filter = card_filter

    def run(self):

        allowed = ["satochip", "seedkeeper"]
        card_filter = _applet_card_filter(self.card_filter, allowed)

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=card_filter)

        if not Satochip_Connector:
            return Destination(BackStackView)

        NewLabel = seed_screens.SeedAddPassphraseScreen(title=_("New Label")).display()

        if "is_back_button" in NewLabel:
            return Destination(BackStackView)

        """Sets a plain text label for the card (Optional)"""
        try:
            (response, sw1, sw2) = Satochip_Connector.card_set_label(NewLabel['passphrase'])
            if sw1 != 0x90 or sw2 != 0x00:
                logger.info("ERROR: Set Label Failed")
                self.run_screen(
                    WarningScreen,
                    title=_("Failed"),
                    status_headline=None,
                    text=_("Set Label Failed..."),
                    show_back_button=True,
                )
            else:
                logger.info("Device Label Updated")
                self.run_screen(
                    LargeIconStatusScreen,
                    title=_("Success"),
                    status_headline=None,
                    text=_("Label Updated"),
                    show_back_button=False,
                )
        except Exception as e:
            self.loading_screen.stop()
            logger.info("Set Label Failed:", str(e))
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=str(e)[:100],
                show_back_button=True,
            )

        return Destination(BackStackView)

class ToolsSeedkeeperView(View):
    VIEW_FREE_SPACE = ButtonOption("View Free Space")
    VIEW_SECRETS = ButtonOption("View Secrets on Card")
    IMPORT_PASSWORD = ButtonOption("Save Password to Card")
    DELETE_SECRET = ButtonOption("Delete Secret from Card")
    LOAD_DESCRIPTOR = ButtonOption("Load MultiSig Descriptor")
    SAVE_DESCRIPTOR = ButtonOption("Save MultiSig Descriptor")
    CLONE_SECRETS = ButtonOption("Clone Card Secrets")
    CARD_SETTINGS = ButtonOption("Card Settings")

    def run(self):
        button_data = [
            self.VIEW_SECRETS,
            self.IMPORT_PASSWORD,
            self.DELETE_SECRET,
            self.LOAD_DESCRIPTOR,
            self.SAVE_DESCRIPTOR,
            self.CLONE_SECRETS,
            self.VIEW_FREE_SPACE,
            self.CARD_SETTINGS,
        ]

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("SeedKeeper"),
            is_button_text_centered=False,
            button_data=button_data
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.VIEW_SECRETS:
            return Destination(ToolsSeedkeeperViewSecretsView)

        elif button_data[selected_menu_num] == self.IMPORT_PASSWORD:
            return Destination(ToolsSeedkeeperImportPasswordView)

        elif button_data[selected_menu_num] == self.DELETE_SECRET:
            return Destination(ToolsSeedkeeperDeleteSecretView)

        elif button_data[selected_menu_num] == self.LOAD_DESCRIPTOR:
            return Destination(ToolsSeedkeeperLoadDescriptorView)
        
        elif button_data[selected_menu_num] == self.SAVE_DESCRIPTOR:
            return Destination(ToolsSeedkeeperSaveDescriptorView)

        elif button_data[selected_menu_num] == self.VIEW_FREE_SPACE:
            return Destination(ToolsSeedkeeperFreeSpaceView)

        elif button_data[selected_menu_num] == self.CLONE_SECRETS:
            return Destination(ToolsSeedkeeperCloneSecretsView)

        elif button_data[selected_menu_num] == self.CARD_SETTINGS:
            return Destination(ToolsSeedkeeperCardSettingsView)


class ToolsSeedkeeperCardSettingsView(View):
    """Card-management functions scoped to a SeedKeeper card.

    Formerly lived in the shared 'Common Functions' menu; the applet is now fixed
    by which menu launched it, so each destination gets an explicit card_filter.
    """
    INFO = ButtonOption("Card Info")
    GENUINE = ButtonOption("Genuine Check")
    CHANGE_PIN = ButtonOption("Change PIN")
    CHANGE_LABEL = ButtonOption("Change Label")
    CHANGE_NFC = ButtonOption("Change NFC Policy")
    CONFIGURE_NDEF = ButtonOption("Configure NDEF")
    FACTORY_RESET = ButtonOption("Factory Reset Card")

    _CARD_FILTER = ["seedkeeper"]

    def run(self):
        button_data = [
            self.INFO,
            self.GENUINE,
            self.CHANGE_PIN,
            self.CHANGE_LABEL,
            self.CHANGE_NFC,
            self.CONFIGURE_NDEF,
            self.FACTORY_RESET,
        ]

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("SeedKeeper Settings"),
            is_button_text_centered=False,
            button_data=button_data
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.INFO:
            return Destination(ToolsSmartcardInfoView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.GENUINE:
            return Destination(ToolsSmartcardGenuineCheckView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.CHANGE_PIN:
            return Destination(ToolsSatochipChangePinView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.CHANGE_LABEL:
            return Destination(ToolsSatochipChangeLabelView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.CHANGE_NFC:
            return Destination(ToolsSatochipChangeNFCView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.CONFIGURE_NDEF:
            return Destination(ToolsCommonNdefView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.FACTORY_RESET:
            return Destination(ToolsSatochipFactoryResetView, view_args=dict(card_filter=self._CARD_FILTER))


class ToolsSeedkeeperFreeSpaceView(View):

    def run(self):
        connector = None
        try:
            connector = seedkeeper_utils.init_satochip(
                self,
                init_card_filter=["seedkeeper"],
                require_pin=True,
            )

            if not connector:
                return Destination(BackStackView)

            try:
                free_bytes = seedkeeper_utils.get_seedkeeper_free_memory(connector)
            except Exception as exc:
                # v1 applets have no seedkeeper_get_status (INS 0xA7) and answer
                # 0x6D00, so free space simply cannot be reported for them.
                self.run_screen(
                    WarningScreen,
                    title=_("Error"),
                    status_headline=None,
                    text=seedkeeper_utils.describe_seedkeeper_error(exc, connector),
                    show_back_button=True,
                )
                return Destination(BackStackView)

            free_kib = free_bytes / 1024
            text = _("{} bytes free\n({} KiB)").format(free_bytes, f"{free_kib:.1f}")

            self.run_screen(
                LargeIconStatusScreen,
                title=_("Seedkeeper Free Space"),
                status_headline=None,
                text=text,
                show_back_button=True,
            )
            return Destination(BackStackView)

        except Exception as exc:
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=str(exc),
                show_back_button=True,
            )
            return Destination(BackStackView)

        finally:
            if connector:
                seedkeeper_utils.disconnect_smartcard_connections(self.controller)



class ToolsSeedkeeperCloneSecretsView(View):
    def _collect_exportable_secrets(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        connector = None
        loading_screen = None
        try:
            insert_prompt = self.run_screen(
                LargeIconStatusScreen,
                title=_("Insert Source Card"),
                status_headline=None,
                text=(
                    _("Insert the source Seedkeeper card to copy secrets from, "
                    "then press Continue.")
                ),
                show_back_button=True,
                button_data=[ButtonOption("Continue")],
            )

            if insert_prompt == RET_CODE__BACK_BUTTON:
                return None

            connector = seedkeeper_utils.init_satochip(
                self,
                init_card_filter=["seedkeeper"],
                require_pin=True,
            )

            if not connector:
                return None

            loading_screen = LoadingScreenThread(text=_("Reading Source Card") + "\n\n\n\n\n\n")
            loading_screen.start()

            headers = connector.seedkeeper_list_secret_headers()

            exportable_secrets = []
            skipped_unexportable = 0

            for header in headers:
                export_rights = SEEDKEEPER_DIC_EXPORT_RIGHTS.get(
                    header.get("export_rights"), header.get("export_rights")
                )

                if export_rights != "Plaintext export allowed":
                    skipped_unexportable += 1
                    continue

                try:
                    secret = connector.seedkeeper_export_secret(header["id"], None)
                except Exception:
                    skipped_unexportable += 1
                    continue

                exportable_secrets.append({
                    "header": header,
                    "secret": secret,
                })

            loading_screen.stop()

            if not exportable_secrets:
                self.run_screen(
                    WarningScreen,
                    title=_("No Exportable Secrets"),
                    status_headline=None,
                    text=_("Source card has no secrets that can be cloned."),
                    show_back_button=False,
                )
                return None

            summary_lines = [_("Secrets ready: {}").format(len(exportable_secrets))]
            if skipped_unexportable:
                summary_lines.append(_("Skipped (locked): {}").format(skipped_unexportable))

            self.run_screen(
                LargeIconStatusScreen,
                title=_("Source Ready"),
                status_headline=None,
                text="\n".join(summary_lines),
                show_back_button=False,
            )

            return exportable_secrets

        except Exception as exc:
            if loading_screen:
                loading_screen.stop()
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=str(exc),
                show_back_button=True,
            )
            return None

        finally:
            if loading_screen:
                loading_screen.stop()
            if connector:
                seedkeeper_utils.disconnect_smartcard_connections(self.controller)

    def _clone_to_destination(self, secrets_to_clone):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        connector = None
        loading_screen = None
        try:
            insert_prompt = self.run_screen(
                LargeIconStatusScreen,
                title=_("Insert Destination Card"),
                status_headline=None,
                text=(
                    _("Insert the destination Seedkeeper card to copy secrets to, "
                    "then press Continue.")
                ),
                show_back_button=True,
                button_data=[ButtonOption("Continue")],
            )

            if insert_prompt == RET_CODE__BACK_BUTTON:
                return None, None

            connector = seedkeeper_utils.init_satochip(
                self,
                init_card_filter=["seedkeeper"],
                require_pin=True,
            )

            if not connector:
                return False, (
                    _("Destination Seedkeeper applet not found. "
                    "Re-insert a Seedkeeper card to retry.")
                )

            loading_screen = LoadingScreenThread(text=_("Writing Destination Card") + "\n\n\n\n\n\n")
            loading_screen.start()

            dest_headers = connector.seedkeeper_list_secret_headers()
            existing_fingerprints = {
                header.get("fingerprint")
                for header in dest_headers
                if header.get("fingerprint") is not None
            }

            imported = 0
            skipped_existing = 0
            skipped_unsupported = 0

            for entry in secrets_to_clone:
                header = entry.get("header", {})
                secret = entry.get("secret", {})

                fingerprint = header.get("fingerprint")
                if fingerprint is not None and fingerprint in existing_fingerprints:
                    skipped_existing += 1
                    continue

                secret_type = SEEDKEEPER_DIC_TYPE.get(header.get("type"))
                export_rights = SEEDKEEPER_DIC_EXPORT_RIGHTS.get(header.get("export_rights"))
                label = header.get("label", "")
                subtype = header.get("subtype")

                if not secret_type or not export_rights:
                    skipped_unsupported += 1
                    continue

                try:
                    if subtype is None:
                        new_header = connector.make_header(secret_type, export_rights, label)
                    else:
                        new_header = connector.make_header(
                            secret_type, export_rights, label, subtype=subtype
                        )
                except Exception:
                    skipped_unsupported += 1
                    continue

                if secret.get("secret_list") is not None:
                    secret_dic = {
                        "header": new_header,
                        "secret_list": secret["secret_list"],
                    }
                elif secret.get("secret_encrypted") is not None:
                    secret_dic = {
                        "header": new_header,
                        "secret_encrypted": secret["secret_encrypted"],
                    }
                else:
                    skipped_unsupported += 1
                    continue

                try:
                    fits, required_bytes, free_bytes = seedkeeper_utils.ensure_seedkeeper_capacity(
                        connector, secret_dic
                    )
                except Exception as exc:
                    loading_screen.stop()
                    return False, str(exc)

                if not fits:
                    loading_screen.stop()
                    return False, seedkeeper_utils.format_seedkeeper_space_error(
                        required_bytes, free_bytes
                    )

                connector.seedkeeper_import_secret(secret_dic)
                imported += 1

                if fingerprint is not None:
                    existing_fingerprints.add(fingerprint)

            loading_screen.stop()

            self.run_screen(
                LargeIconStatusScreen,
                title=_("Clone Complete"),
                status_headline=None,
                text=(
                    _("Imported: {}\nSkipped Existing: {}\nSkipped Unsupported: {}").format(imported, skipped_existing, skipped_unsupported)
                ),
                show_back_button=False,
                button_data=[ButtonOption("Continue")],
            )

            return True, None

        except Exception as exc:
            if loading_screen:
                loading_screen.stop()
            return False, seedkeeper_utils.describe_seedkeeper_error(exc, connector)

        finally:
            if loading_screen:
                loading_screen.stop()
            if connector:
                seedkeeper_utils.disconnect_smartcard_connections(self.controller)

    def run(self):
        secrets_to_clone = self._collect_exportable_secrets()

        if not secrets_to_clone:
            return Destination(BackStackView)

        while True:
            result, error_message = self._clone_to_destination(secrets_to_clone)

            if result is False:
                retry_choice = self.run_screen(
                    WarningScreen,
                    title=_("Clone Failed"),
                    status_headline=None,
                    text=error_message or _("Unable to write to destination card."),
                    show_back_button=False,
                    button_data=[ButtonOption("Try Again"), ButtonOption("Exit to Home")],
                )

                if retry_choice == 0:
                    continue

                return Destination(MainMenuView)

            if result is not True:
                return Destination(BackStackView)

            choice = self.run_screen(
                ButtonListScreen,
                title=_("Clone Another Card?"),
                is_button_text_centered=False,
                button_data=[ButtonOption("Yes"), ButtonOption("No")],
                show_back_button=True,
            )

            if choice != 0:
                return Destination(BackStackView)

class ToolsSeedkeeperViewSecretsView(View):

    def entropy_to_mnemonic(self, entropy_bytes, wordlist):
        # See SeedKeeperSelectView.entropy_to_mnemonic: `mnemonic` was imported
        # but never declared as a dependency. embit is already required and is
        # English-only, matching project policy; a SeedKeeper secret declaring
        # any other wordlist is refused rather than mis-decoded.
        from embit import bip39

        if wordlist not in (None, "english"):
            raise ValueError(_("Unsupported BIP-39 wordlist: {}. Only English is supported.").format(wordlist))

        return bip39.mnemonic_from_bytes(bytes(entropy_bytes))  # str

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread
        # Safe defaults so the except handler never references unbound names
        # when an exception fires before these variables are assigned.
        selected_menu_num = RET_CODE__BACK_BUTTON
        secret_dict = {}
        try:
            Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["seedkeeper"])
            
            if not Satochip_Connector:
                return Destination(BackStackView)

            self.loading_screen = LoadingScreenThread(text=_("Listing Secrets") + "\n\n\n\n\n\n")
            self.loading_screen.start()

            headers = Satochip_Connector.seedkeeper_list_secret_headers()

            self.loading_screen.stop()

            headers_parsed = []
            button_data = []
            for header in headers:
                sid = header['id']
                stype = SEEDKEEPER_DIC_TYPE.get(header['type'], hex(header['type']))  # hex(header['type'])
                subtype = header['subtype']
                label = stype
                if stype == "Password":
                    label = _("Pass:") + header['label']
                elif stype == "BIP39 mnemonic": # Older Seedkeeper v1 BIP39 seeds
                    label = _("Seed:") + header['label']
                elif stype == 'Masterseed' and subtype==0x01: # Newer SeedKeeper V2 Seeds
                    label = _("Seed:") + header['label']
                elif stype == "2FA secret":
                    label = "2FA:" + header['label']
                elif stype == "Descriptor":
                    label = _("Descriptor:") + header['label']
                elif stype == "Data":
                    label = _("Data:") + header['label']
                else: 
                    label = header['label']
                origin = SEEDKEEPER_DIC_ORIGIN.get(header['origin'], hex(header['origin']))  # hex(header['origin'])
                export_rights = SEEDKEEPER_DIC_EXPORT_RIGHTS.get(header['export_rights'],
                                                                 hex(header[
                                                                         'export_rights']))  # str(header['export_rights'])
                export_nbplain = str(header['export_nbplain'])
                export_nbsecure = str(header['export_nbsecure'])
                export_nbcounter = str(header['export_counter']) if header['type'] == 0x70 else 'N/A'
                fingerprint = header['fingerprint']

                if export_rights == 'Plaintext export allowed':
                    if len(label) == 0: label = _("Unnamed Secret")
                    headers_parsed.append((sid, label))
                    button_data.append(ButtonOptionWithoutTranslation(label))

            logger.debug("headers_parsed: %s", headers_parsed)
            if len(headers_parsed) < 1:
                self.run_screen(
                WarningScreen,
                title=_("No Secrets to Load"),
                status_headline=None,
                text=_("No Secrets to Load from Seedkeeper"),
                show_back_button=False,
                )   
                return Destination(BackStackView)

            selected_menu_num = self.run_screen(
                ButtonListScreen,
                title=_("Select Secret"),
                is_button_text_centered=False,
                button_data=button_data,
                show_back_button=True,
            )

            if selected_menu_num == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)

            self.loading_screen = LoadingScreenThread(text=_("Loading Secret") + "\n\n\n\n\n\n")
            self.loading_screen.start()

            secret_dict = Satochip_Connector.seedkeeper_export_secret(headers_parsed[selected_menu_num][0], None)

            self.loading_screen.stop()

            stype = SEEDKEEPER_DIC_TYPE.get(secret_dict['type'], hex(secret_dict['type']))  # hex(header['type'])

            if 'mnemonic' in stype:
                secret_dict['secret'] = unhexlify(secret_dict['secret'])[1:].decode().rstrip("\x00")

                bip39_secret = secret_dict['secret']

                secret_size = secret_dict['secret_list'][0]
                secret_mnemonic = bip39_secret[:secret_size]
                secret_passphrase = bip39_secret[secret_size + 1:]

                secret_dict['secret'] = "Mnemonic:" + secret_mnemonic + " Passphrase:" + secret_passphrase

            #elif stype == 'BIP39 mnemonic v2':
            elif stype == 'Masterseed' and subtype==0x01:

                # this format is backward compatible with Masterseed (BIP39 info appended after Masterseed)
                # mnemonic in compressed format using entropy (16-32 bytes)
                secret_raw_hex = secret_dict['secret']
                secret_raw_bytes = bytes.fromhex(secret_raw_hex)
                
                offset = 0
                masterseed_size = secret_raw_bytes[offset]
                offset+=1

                masterseed_bytes= secret_raw_bytes[offset: (offset+masterseed_size)]
                offset+=masterseed_size
                masterseed_hex= masterseed_bytes.hex()

                wordlist_byte = secret_raw_bytes[offset]
                offset+=1
                wordlist = BIP39_WORDLIST_DIC.get(wordlist_byte)
                if wordlist is None:
                    logger.info("Error: unsupported BIP39 wordlist identifier encountered")
                    exit()
                
                entropy_size = secret_raw_bytes[offset]
                offset+=1

                entropy_bytes = secret_raw_bytes[offset:(offset+entropy_size)]
                offset+=entropy_size
                try:
                    bip39_mnemonic = self.entropy_to_mnemonic(entropy_bytes, wordlist)

                except Exception as ex:
                    logger.info(f"Error during entropy conversion: {ex}")
                    bip39_mnemonic = _("failed to convert entropy: {}").format(entropy_bytes.hex())

                passphrase_size= secret_raw_bytes[offset]
                offset+=1

                passphrase_bytes= secret_raw_bytes[offset: (offset+passphrase_size)]
                offset+=passphrase_size
                try:
                    passphrase = passphrase_bytes.decode("utf-8")
                except Exception as ex:
                    logger.info(f"Error during passphrase decoding: {ex}")
                    passphrase = _("failed to decode passphrase bytes: {}").format(passphrase_bytes.hex())

                secret_dict['secret']= f'BIP39 mnemonic: "{bip39_mnemonic}" \nPassphrase: "{passphrase}"'  

            elif stype == 'Password':
                
                password_length = secret_dict['secret_list'][0]
                try:
                    login_length = secret_dict['secret_list'][password_length + 1]
                    url_length = secret_dict['secret_list'][password_length + login_length + 2]
                except IndexError: # Older Seedkeeper software didn't include these optional fields
                    login_length = 0
                    url_length = 0

                secret_string = ""

                # Password is always present, so no need to test for this
                password_text = binascii.unhexlify(secret_dict['secret'])[1:password_length+1].decode()
                secret_string += " Password:" + "\"" + password_text + "\""

                if login_length > 0:
                    login_text = binascii.unhexlify(secret_dict['secret'])[
                                    password_length + 2: password_length + login_length + 2].decode()
                    secret_string += " Login:" + "\"" + login_text + "\""

                if url_length > 0:
                    url_text = binascii.unhexlify(secret_dict['secret'])[-url_length:].decode()
                    secret_string += " URL:" + "\"" + url_text + "\""

                secret_dict['secret'] = secret_string


            elif stype in ('Descriptor', 'Data', 'Public Key'):
                payload_bytes = unhexlify(secret_dict['secret'])[2:]
                try:
                    secret_dict['secret'] = payload_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    # Secrets written by other tools aren't guaranteed to be text
                    logger.info("Secret payload is not utf-8 text; showing as hex")
                    secret_dict['secret'] = payload_bytes.hex()

            else:
                secret_dict['secret'] =  secret_dict['secret'][2:]

            selected_menu_num = self.run_screen(
                LargeIconStatusScreen,
                title=secret_dict['label'],
                status_headline=None,
                text = secret_dict['secret'],
                status_icon_size=0,
                show_back_button=True,
                button_data=[ButtonOption("Show as QR")],
            )

            if selected_menu_num == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)
            else:
                from seedsigner.gui.screens.screen import QRDisplayScreen
                from seedsigner.models.encode_qr import GenericStaticQrEncoder

                qr_encoder = GenericStaticQrEncoder(data=secret_dict['secret'])
                self.run_screen(
                    QRDisplayScreen,
                    qr_encoder=qr_encoder,
                )

            return Destination(BackStackView)
            
        except Exception as e:
            logger.info(e)
            try:
                self.loading_screen.stop()
            except Exception:
                pass
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=str(e),
                show_back_button=True,
                button_data=[ButtonOption("Show as QR")],
            )

            if selected_menu_num == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)
            else:
                from seedsigner.gui.screens.screen import QRDisplayScreen
                from seedsigner.models.encode_qr import GenericStaticQrEncoder

                qr_encoder = GenericStaticQrEncoder(data=secret_dict.get('secret', str(e)))
                self.run_screen(
                    QRDisplayScreen,
                    qr_encoder=qr_encoder,
                )

            return Destination(BackStackView)



class ToolsSeedkeeperImportPasswordView(View):
    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        secret_label = seed_screens.SeedAddPassphraseScreen(title=_("Secret Label")).display()
        if "is_back_button" in secret_label:
            return Destination(BackStackView)

        secret_text = seed_screens.SeedAddPassphraseScreen(title=_("Secret Text")).display()
        if "is_back_button" in secret_text:
            return Destination(BackStackView)

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["seedkeeper"])
        if not Satochip_Connector:
            return Destination(BackStackView)
        
        header = Satochip_Connector.make_header("Password", "Plaintext export allowed", secret_label['passphrase'])
        secret_text_list = list(bytes(secret_text['passphrase'], 'utf-8'))
        secret_list = [len(secret_text_list)] + secret_text_list
        secret_dic = {'header': header, 'secret_list': secret_list}

        try:
            fits, required_bytes, free_bytes = seedkeeper_utils.ensure_seedkeeper_capacity(
                Satochip_Connector, secret_dic
            )
        except Exception as e:
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=str(e),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)

        if not fits:
            self.run_screen(
                WarningScreen,
                title=_("Not Enough Space"),
                status_headline=None,
                text=seedkeeper_utils.format_seedkeeper_space_error(required_bytes, free_bytes),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)
        try:
            self.loading_screen = LoadingScreenThread(text=_("Saving Secret") + "\n\n\n\n\n\n")
            self.loading_screen.start()

            (sid, fingerprint) = Satochip_Connector.seedkeeper_import_secret(secret_dic)

            self.loading_screen.stop()

            logger.info("Imported - SID:", sid, " Fingerprint:", fingerprint)
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("Password Imported"),
                show_back_button=False,
            )
        except Exception as e:
            logger.info(e)
            self.loading_screen.stop()
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=seedkeeper_utils.describe_seedkeeper_error(
                    e, Satochip_Connector, fallback=_("Password Import Failed")
                ),
                show_back_button=False,
            )
        
        return Destination(BackStackView)

class ToolsSeedkeeperDeleteSecretView(View):

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread
        # Bound up front so the except handler can safely reference it even when
        # init_satochip() itself is what raised.
        Satochip_Connector = None
        try:
            Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["seedkeeper"])
            
            if not Satochip_Connector:
                return Destination(BackStackView)

            # for v1, secret deletion is not supported
            status = Satochip_Connector.card_get_status()[3]
            if status['protocol_minor_version'] == 1:
                raise ValueError(_("Secret deletion is not supported on Seedkeeper v1"))

            self.loading_screen = LoadingScreenThread(text=_("Listing Secrets") + "\n\n\n\n\n\n")
            self.loading_screen.start()

            headers = Satochip_Connector.seedkeeper_list_secret_headers()

            self.loading_screen.stop()

            headers_parsed = []
            button_data = []
            for header in headers:
                sid = header['id']
                stype = SEEDKEEPER_DIC_TYPE.get(header['type'], hex(header['type']))  # hex(header['type'])
                subtype = header['subtype']
                label = stype
                if stype == "Password":
                    label = _("Pass:") + header['label']
                elif stype == "BIP39 mnemonic": # Older Seedkeeper v1 BIP39 seeds
                    label = _("Seed:") + header['label']
                elif stype == 'Masterseed' and subtype==0x01: # Newer SeedKeeper V2 Seeds
                    label = _("Seed:") + header['label']
                elif stype == "2FA secret":
                    label = "2FA:" + header['label']
                elif stype == "Descriptor":
                    label = _("Descriptor:") + header['label']
                elif stype == "Data":
                    label = _("Data:") + header['label']
                else: 
                    label = header['label']
                origin = SEEDKEEPER_DIC_ORIGIN.get(header['origin'], hex(header['origin']))  # hex(header['origin'])
                export_rights = SEEDKEEPER_DIC_EXPORT_RIGHTS.get(header['export_rights'],
                                                                 hex(header[
                                                                         'export_rights']))  # str(header['export_rights'])
                export_nbplain = str(header['export_nbplain'])
                export_nbsecure = str(header['export_nbsecure'])
                export_nbcounter = str(header['export_counter']) if header['type'] == 0x70 else 'N/A'
                fingerprint = header['fingerprint']

                if export_rights == 'Plaintext export allowed':
                    if len(label) == 0: label = _("Unnamed Secret")
                    headers_parsed.append((sid, label))
                    button_data.append(ButtonOptionWithoutTranslation(label))

            logger.debug("headers_parsed: %s", headers_parsed)
            if len(headers_parsed) < 1:
                self.run_screen(
                WarningScreen,
                title=_("No Secrets to Load"),
                status_headline=None,
                text=_("No Secrets to Load from Seedkeeper"),
                show_back_button=False,
                )   
                return Destination(BackStackView)

            selected_menu_num = self.run_screen(
                ButtonListScreen,
                title=_("Select Secret"),
                is_button_text_centered=False,
                button_data=button_data,
                show_back_button=True,
            )

            if selected_menu_num == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)

            warning_screen_num = DireWarningScreen(
                status_headline=_("Delete Confirmation"),
                text=_("This will delete this secret, this cannot be un-done"),
            ).display()

            if warning_screen_num == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)

            self.loading_screen = LoadingScreenThread(text=_("Deleting Secret") + "\n\n\n\n\n\n")
            self.loading_screen.start()

            result = Satochip_Connector.seedkeeper_reset_secret(headers_parsed[selected_menu_num][0])

            self.loading_screen.stop()

            LargeIconStatusScreen(
                text=_("Secret Deleted"),
            ).display()

            return Destination(BackStackView)
            
        except Exception as e:
            logger.info(e)
            self.loading_screen.stop()
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=seedkeeper_utils.describe_seedkeeper_error(e, Satochip_Connector),
                show_back_button=True,
            )
            return Destination(BackStackView)

class ToolsSeedkeeperLoadDescriptorView(View):
    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread
        from seedsigner.views.seed_views import MultisigWalletDescriptorView
        try:
            Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["seedkeeper"])
            
            if not Satochip_Connector:
                return Destination(BackStackView)

            self.loading_screen = LoadingScreenThread(text=_("Retrieving List of Secrets") + "\n\n\n\n\n\n")
            self.loading_screen.start()

            headers = Satochip_Connector.seedkeeper_list_secret_headers()

            multisig_descriptor_secrets = []
            xpub_secrets = []
            button_data = []
            for header in headers:
                sid = header['id']
                stype = SEEDKEEPER_DIC_TYPE.get(header['type'], hex(header['type']))  # hex(header['type'])
                subtype = header['subtype']
                label = header['label']
                origin = SEEDKEEPER_DIC_ORIGIN.get(header['origin'], hex(header['origin']))  # hex(header['origin'])
                export_rights = SEEDKEEPER_DIC_EXPORT_RIGHTS.get(header['export_rights'],
                                                                 hex(header[
                                                                         'export_rights']))  # str(header['export_rights'])
                export_nbplain = str(header['export_nbplain'])
                export_nbsecure = str(header['export_nbsecure'])
                export_nbcounter = str(header['export_counter']) if header['type'] == 0x70 else 'N/A'
                fingerprint = header['fingerprint']

                if export_rights == 'Plaintext export allowed':
                    # Check for Seedkeeper V1 style Descriptors
                    if "msig_desc_" in label:
                        multisig_descriptor_secrets.append((sid, label.replace("msig_desc_", "")))
                        button_data.append(ButtonOptionWithoutTranslation(label.replace("msig_desc_", "")))

                    if "xpub_" in label:
                        xpub_secrets.append((sid, label))

                    # Check for Seedkeeper V2 Style Descriptors
                    if stype == "Descriptor": 
                        multisig_descriptor_secrets.append((sid, label))
                        button_data.append(ButtonOptionWithoutTranslation(label))

            logger.debug("Found %d multisig descriptor secrets", len(multisig_descriptor_secrets))
            logger.debug("Found %d xpub secrets", len(xpub_secrets))

            self.loading_screen.stop()

            if len(multisig_descriptor_secrets) < 1:
                self.run_screen(
                WarningScreen,
                title=_("No Descriptors"),
                status_headline=None,
                text=_("No Multisig Descriptors to Load from Seedkeeper"),
                show_back_button=False,
                )   
                return Destination(BackStackView)

            selected_menu_num = self.run_screen(
                ButtonListScreen,
                title=_("Select Descriptor"),
                is_button_text_centered=False,
                button_data=button_data,
                show_back_button=True,
            )

            if selected_menu_num == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)
            
            self.loading_screen = LoadingScreenThread(text=_("Loading Descriptor") + "\n\n\n\n\n\n")
            self.loading_screen.start()

            secret_dict = Satochip_Connector.seedkeeper_export_secret(multisig_descriptor_secrets[selected_menu_num][0], None)

            stype = SEEDKEEPER_DIC_TYPE.get(secret_dict['type'], hex(secret_dict['type']))  # hex(header['type'])

            if stype == "Descriptor": # Seedkeeper V2
                try:
                    secret_template = _decode_seedkeeper_text(secret_dict)
                except UnicodeDecodeError:
                    self.loading_screen.stop()
                    self.run_screen(
                        WarningScreen,
                        title=_("Error"),
                        status_headline=_("Unreadable Descriptor"),
                        text=_("This descriptor is not stored as text and can't be loaded."),
                        show_back_button=True,
                    )
                    return Destination(BackStackView)
            else:
                secret_dict['secret'] = unhexlify(secret_dict['secret'])[1:].decode()
                secret_template = secret_dict['secret']

                for idx, (xpub_secret_id, xpub_secret_label) in enumerate(xpub_secrets):
                    if xpub_secret_label in secret_template:
                        logger.debug("Matched on an xpub secret label at index %d", idx)
                        secret_dict = Satochip_Connector.seedkeeper_export_secret(xpub_secret_id, None)
                        secret_dict['secret'] = unhexlify(secret_dict['secret'])[1:].decode()
                        secret_template = secret_template.replace(xpub_secret_label, secret_dict['secret'])
                
            # Depending on where the descriptor came from when imported into the SeedKeeper, it may need some characters swapped to work with Embit
            secret_template = secret_template.replace("<","{").replace(">","}").replace(";",",")

            # Ensure keys include branch/index wildcards so the Address Explorer
            # derives distinct per-index addresses for receive and change.
            secret_template = embit_utils.normalize_descriptor_str(secret_template)

            self.controller.multisig_wallet_descriptor = Descriptor.from_string(secret_template)
            
            self.loading_screen.stop()

            # Checked against the psbt under review, if any, before it is trusted to
            # identify change.
            from seedsigner.views.seed_views import VerifyMultisigWalletDescriptorView
            return Destination(VerifyMultisigWalletDescriptorView, skip_current_view=True)
            

        except Exception as e:
            self.loading_screen.stop()
            logger.info(e)
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=str(e),
                show_back_button=True,
            )
            return Destination(BackStackView)


class ToolsSeedkeeperSaveDescriptorView(View):
    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread
        # Bound up front so the except handler can safely reference it even when
        # the failure happens before the card connection is established.
        Satochip_Connector = None
        try:
            # Load
            descriptor = self.controller.multisig_wallet_descriptor

            if descriptor == None:
                # No descriptor loaded, can't proceed further
                self.run_screen(
                    WarningScreen,
                    title=_("Error"),
                    status_headline=_("No Multisig Descriptor Loaded"),
                    text=_("Nothing to save..."),
                    show_back_button=True,
                )
        
                return Destination(BackStackView)

            # Break up the descriptor for efficient storage on SeedKeeper Cards
            descriptor_string = descriptor.to_string()

            logger.debug("descriptor_string: %s", descriptor_string)

            # Prompt for Descriptor Name
            ret = seed_screens.SeedAddPassphraseScreen(title=_("Descriptor Label")).display()

            if "is_back_button" in ret:
                return Destination(BackStackView)

            # Set up our connection to the card
            Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["seedkeeper"])

            if not Satochip_Connector:
                return Destination(BackStackView)
            
            self.loading_screen = LoadingScreenThread(text=_("Saving Secrets") + "\n\n\n\n\n\n")
            self.loading_screen.start()

            status = Satochip_Connector.card_get_status()[3]
            secrets_imported = 0
            secrets_skipped = 0

            key_strings = []

            if status['protocol_minor_version'] == 1: # Format needed for Seedkeeper v1 cards
                secret_type = "Password"
                # Split up the descriptor into smaller strings (needed for SeedKeeper v1)
                for key in descriptor.keys:
                    key_string = key.to_string()
                    key_name = "xpub_" + hexlify(key.fingerprint).decode()
                    
                    descriptor_string = descriptor_string.replace(key_string, key_name)
                    key_strings.append((key_name, key_string))

                key_strings.append(("msig_desc_" + ret['passphrase'], descriptor_string))
            
            else: # For Seedkeeper V2, we can just store the whole descriptor as-is
                secret_type = "Descriptor"
                key_strings.append((ret['passphrase'], descriptor_string))

            # Check for existing secrets on the Seedkeeper (Related to this descriptor)
            headers = Satochip_Connector.seedkeeper_list_secret_headers()

            multisig_descriptor_secrets = []
            xpub_labels = []
            button_data = []
            for header in headers:
                sid = header['id']
                stype = SEEDKEEPER_DIC_TYPE.get(header['type'], hex(header['type']))  # hex(header['type'])
                label = header['label']
                origin = SEEDKEEPER_DIC_ORIGIN.get(header['origin'], hex(header['origin']))  # hex(header['origin'])
                export_rights = SEEDKEEPER_DIC_EXPORT_RIGHTS.get(header['export_rights'],
                                                                    hex(header[
                                                                            'export_rights']))  # str(header['export_rights'])
                export_nbplain = str(header['export_nbplain'])
                export_nbsecure = str(header['export_nbsecure'])
                export_nbcounter = str(header['export_counter']) if header['type'] == 0x70 else 'N/A'
                fingerprint = header['fingerprint']

                if export_rights == 'Plaintext export allowed':
                    if "msig_desc_" in label:
                        multisig_descriptor_secrets.append((sid, label.replace("msig_desc_", "")))
                        button_data.append(ButtonOptionWithoutTranslation(label.replace("msig_desc_", "")))

                    if "xpub_" in label:
                        xpub_labels.append(ButtonOptionWithoutTranslation(label))

                    # Check for Seedkeeper V2 Style Descriptors
                    if stype == "Descriptor": 
                        multisig_descriptor_secrets.append((sid, label))

            logger.debug("Found %d multisig descriptor secrets", len(multisig_descriptor_secrets))
            logger.debug("Found %d xpub labels", len(xpub_labels))

            multisig_descriptor_templates = []

            for secret_id, secret_label in multisig_descriptor_secrets:
                secret_dict = Satochip_Connector.seedkeeper_export_secret(secret_id, None)

                # V2 "Descriptor" secrets are stored with a 2-byte length prefix,
                # while V1 "Password"-style secrets use a 1-byte prefix. The shared
                # decode helper tries the 2-byte form first, then 1-byte, then raw,
                # so re-reading an existing V2 Descriptor no longer trips a utf-8
                # decode error (we were stripping only one byte with [1:]).
                # Existing secrets are only read here to skip duplicates, so one
                # that isn't utf-8 text (e.g. written by another tool) must not
                # block saving the new descriptor.
                try:
                    multisig_descriptor_templates.append(_decode_seedkeeper_text(secret_dict))
                except UnicodeDecodeError:
                    logger.info("Skipping existing descriptor secret that is not utf-8 text")
                    continue

                logger.debug("Decoded existing descriptor template")

            logger.debug("Loaded %d multisig descriptor templates from Seedkeeper", len(multisig_descriptor_templates))

            # Do not log key_strings directly, as it may contain sensitive descriptor labels or passphrases
            logger.debug("Prepared %d key strings for Seedkeeper import", len(key_strings))

            # Add required secrets to seedkeeper
            for idx, (secret_label, secret_text) in enumerate(key_strings):
                if secret_text in multisig_descriptor_templates or secret_label in xpub_labels:
                    # Do not log secret labels directly, as they may contain sensitive information
                    logger.debug("Matched existing secret at index %d; skipping import", idx)
                    secrets_skipped += 1
                    continue
                header = Satochip_Connector.make_header(secret_type, "Plaintext export allowed", secret_label)
                if secret_type == "Password":
                    secret_text_list = list(bytes(secret_text, 'utf-8'))
                    secret_list = [len(secret_text_list)] + secret_text_list
                else:
                    secret_text_list = list(bytes(secret_text, 'utf-8'))
                    secret_list = list(len(secret_text_list).to_bytes(2,"big")) + secret_text_list
                secret_dic = {'header': header, 'secret_list': secret_list}
                try:
                    fits, required_bytes, free_bytes = seedkeeper_utils.ensure_seedkeeper_capacity(
                        Satochip_Connector, secret_dic
                    )
                except Exception as e:
                    self.loading_screen.stop()
                    self.run_screen(
                        WarningScreen,
                        title=_("Error"),
                        status_headline=None,
                        text=str(e),
                        show_back_button=True,
                    )
                    return Destination(BackStackView)

                if not fits:
                    self.loading_screen.stop()
                    self.run_screen(
                        WarningScreen,
                        title=_("Not Enough Space"),
                        status_headline=None,
                        text=seedkeeper_utils.format_seedkeeper_space_error(required_bytes, free_bytes),
                        show_back_button=True,
                    )
                    return Destination(BackStackView)
                (sid, fingerprint) = Satochip_Connector.seedkeeper_import_secret(secret_dic)
                logger.info("Imported - SID: %s Fingerprint: %s", sid, fingerprint)
                secrets_imported += 1

            self.loading_screen.stop()

            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("Multisig Descriptor Exported.\nExported: {}\nSkipped: {}").format(secrets_imported, secrets_skipped),
                show_back_button=False,
            )

        except Exception as e:
            self.loading_screen.stop()
            logger.info(e)
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=seedkeeper_utils.describe_seedkeeper_error(e, Satochip_Connector),
                show_back_button=True,
            )
        
        return Destination(BackStackView)

class ToolsSatochipView(View):
    IMPORT_SEED = ButtonOption("Initialise with Seed")
    EXPORT_XPUB = ButtonOption("Export Xpub")
    VIEW_FINGERPRINT = ButtonOption("View Master Fingerprint")
    LOAD_DESCRIPTOR = ButtonOption("Load as Descriptor")
    LOAD_PSBT = ButtonOption("Load PSBT")
    CARD_SETTINGS = ButtonOption("Card Settings")
    ADVANCED = ButtonOption("Advanced")

    def run(self):
        button_data = [
            self.IMPORT_SEED,
            self.EXPORT_XPUB,
            self.VIEW_FINGERPRINT,
            self.LOAD_DESCRIPTOR,
            self.LOAD_PSBT,
            self.CARD_SETTINGS,
            self.ADVANCED,
        ]
        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title="Satochip",
            is_button_text_centered=False,
            button_data=button_data
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.IMPORT_SEED:
            return Destination(ToolsSatochipImportSeedView)

        elif button_data[selected_menu_num] == self.EXPORT_XPUB:
            return Destination(SatochipExportXpubSigTypeView)

        elif button_data[selected_menu_num] == self.VIEW_FINGERPRINT:
            return Destination(ToolsSmartcardViewFingerprintView, view_args=dict(card_filter=["satochip"]))

        elif button_data[selected_menu_num] == self.LOAD_DESCRIPTOR:
            return Destination(SatochipLoadDescriptorScriptTypeView)
        elif button_data[selected_menu_num] == self.LOAD_PSBT:
            return Destination(ToolsSatochipLoadPsbtView)
        elif button_data[selected_menu_num] == self.CARD_SETTINGS:
            return Destination(ToolsSatochipCardSettingsView)
        elif button_data[selected_menu_num] == self.ADVANCED:
            return Destination(ToolsSatochipAdvancedView)


class ToolsSatochipCardSettingsView(View):
    """Card-management functions scoped to a Satochip card.

    Formerly lived in the shared 'Common Functions' menu; the applet is now fixed
    by which menu launched it, so each destination gets an explicit card_filter.
    """
    INFO = ButtonOption("Card Info")
    GENUINE = ButtonOption("Genuine Check")
    CHANGE_PIN = ButtonOption("Change PIN")
    CHANGE_LABEL = ButtonOption("Change Label")
    CHANGE_NFC = ButtonOption("Change NFC Policy")
    FACTORY_RESET = ButtonOption("Factory Reset Card")

    _CARD_FILTER = ["satochip"]

    def run(self):
        button_data = [
            self.INFO,
            self.GENUINE,
            self.CHANGE_PIN,
            self.CHANGE_LABEL,
            self.CHANGE_NFC,
            self.FACTORY_RESET,
        ]

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Satochip Settings"),
            is_button_text_centered=False,
            button_data=button_data
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.INFO:
            return Destination(ToolsSmartcardInfoView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.GENUINE:
            return Destination(ToolsSmartcardGenuineCheckView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.CHANGE_PIN:
            return Destination(ToolsSatochipChangePinView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.CHANGE_LABEL:
            return Destination(ToolsSatochipChangeLabelView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.CHANGE_NFC:
            return Destination(ToolsSatochipChangeNFCView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.FACTORY_RESET:
            return Destination(ToolsSatochipFactoryResetView, view_args=dict(card_filter=self._CARD_FILTER))


class ToolsSmartcardViewFingerprintView(View):
    """Show the card's BIP-32 master key fingerprint without running the xpub export.

    Issue #401. The fingerprint is derived from the master extended public key at
    path ``m``; the script type used to serialize it does not change the underlying
    master public key, so a fixed xtype is fine. Works on both the pysatochip and
    keycard-compat backends (the parent menu sets ``smartcard_backend_preference``).
    """

    def __init__(self, card_filter=None):
        super().__init__()
        self.card_filter = card_filter if card_filter else ["satochip"]

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        Satochip_Connector = seedkeeper_utils.init_satochip(
            self, init_card_filter=self.card_filter
        )
        if not Satochip_Connector:
            return Destination(BackStackView)

        network = self.settings.get_value(SettingsConstants.SETTING__NETWORK)
        is_mainnet = network == SettingsConstants.MAINNET

        loading = LoadingScreenThread(text=_("Reading master key..."))
        loading.start()
        try:
            master_xpub = Satochip_Connector.card_bip32_get_xpub("", "p2wpkh", is_mainnet)
        except Exception as e:
            loading.stop()
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=_("Could not read master key:\n{}").format(str(e)[:80]),
                show_back_button=True,
            )
            return Destination(BackStackView)
        finally:
            loading.stop()

        try:
            fingerprint_hex = hexlify(HDKey.from_string(master_xpub).my_fingerprint).decode("utf-8")
        except Exception as e:
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=_("Invalid master key:\n{}").format(str(e)[:80]),
                show_back_button=True,
            )
            return Destination(BackStackView)

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Master Fingerprint"),
            status_headline=None,
            text=fingerprint_hex,
            show_back_button=True,
        )
        return Destination(BackStackView)


class ToolsKeycardView(View):
    IMPORT_SEED = ButtonOption("Initialise with Seed")
    EXPORT_XPUB = ButtonOption("Export Xpub")
    VIEW_FINGERPRINT = ButtonOption("View Master Fingerprint")
    LOAD_DESCRIPTOR = ButtonOption("Load as Descriptor")
    LOAD_PSBT = ButtonOption("Load PSBT")
    CHANGE_PIN = ButtonOption("Change PIN")
    CHANGE_PUK = ButtonOption("Set PUK")
    UNBLOCK_PIN = ButtonOption("Unblock PIN with PUK")
    SET_NAME = ButtonOption("Set Name")
    REMOVE_SEED = ButtonOption("Remove Seed")
    FACTORY_RESET = ButtonOption("Factory Reset Card")
    ADVANCED = ButtonOption("Advanced")

    def run(self):
        self.controller.smartcard_backend_preference = "keycard"
        button_data = [
            self.IMPORT_SEED,
            self.EXPORT_XPUB,
            self.VIEW_FINGERPRINT,
            self.LOAD_DESCRIPTOR,
            self.LOAD_PSBT,
            self.CHANGE_PIN,
            self.CHANGE_PUK,
            self.UNBLOCK_PIN,
            self.SET_NAME,
            self.REMOVE_SEED,
            self.FACTORY_RESET,
            self.ADVANCED,
        ]
        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title="KeyCard",
            is_button_text_centered=False,
            button_data=button_data,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.IMPORT_SEED:
            return Destination(ToolsSatochipImportSeedView)

        elif button_data[selected_menu_num] == self.EXPORT_XPUB:
            return Destination(SatochipExportXpubSigTypeView)

        elif button_data[selected_menu_num] == self.VIEW_FINGERPRINT:
            # Keycard-compat backend still keys off the 'satochip' card filter;
            # smartcard_backend_preference ("keycard") is set above.
            return Destination(ToolsSmartcardViewFingerprintView, view_args=dict(card_filter=["satochip"]))

        elif button_data[selected_menu_num] == self.LOAD_DESCRIPTOR:
            return Destination(SatochipLoadDescriptorScriptTypeView)

        elif button_data[selected_menu_num] == self.LOAD_PSBT:
            return Destination(ToolsSatochipLoadPsbtView)

        elif button_data[selected_menu_num] == self.CHANGE_PIN:
            return Destination(ToolsKeycardChangePinView)

        elif button_data[selected_menu_num] == self.CHANGE_PUK:
            return Destination(ToolsKeycardChangePukView)

        elif button_data[selected_menu_num] == self.UNBLOCK_PIN:
            return Destination(ToolsKeycardUnblockPinView)

        elif button_data[selected_menu_num] == self.SET_NAME:
            return Destination(ToolsKeycardSetNameView)

        elif button_data[selected_menu_num] == self.REMOVE_SEED:
            return Destination(ToolsKeycardRemoveSeedView)

        elif button_data[selected_menu_num] == self.FACTORY_RESET:
            return Destination(ToolsKeycardFactoryResetView)

        elif button_data[selected_menu_num] == self.ADVANCED:
            return Destination(ToolsKeycardAdvancedView)


class ToolsKeycardAdvancedView(View):
    BENCHMARK = ButtonOption("Benchmark Signing")
    BENCHMARK_MESSAGE = ButtonOption("Benchmark Message Signing")
    BIAS_TEST = ButtonOption("Check signing bias")

    def run(self):
        button_data = [self.BENCHMARK, self.BENCHMARK_MESSAGE, self.BIAS_TEST]
        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("KeyCard Advanced"),
            is_button_text_centered=False,
            button_data=button_data,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.BENCHMARK:
            return Destination(ToolsKeycardBenchmarkSignView)

        elif button_data[selected_menu_num] == self.BENCHMARK_MESSAGE:
            return Destination(ToolsKeycardBenchmarkMessageSignView)

        elif button_data[selected_menu_num] == self.BIAS_TEST:
            from seedsigner.views.keycard_bias import ToolsKeycardBiasCheckView
            return Destination(ToolsKeycardBiasCheckView)


def _keycard_benchmark_pubkey(connector, derivation_path: str):
    """Get the signing pubkey from Keycard at the given leaf path.

    Uses card_bip32_get_extendedkey (like Satochip's _get_extended_key) so the
    benchmark verifies signatures against the same key the card actually uses.
    """
    from embit import ec

    path = format_path_string(derivation_path)
    key, _chaincode = connector.card_bip32_get_extendedkey(path)
    return ec.PublicKey.parse(key.get_public_key_bytes(compressed=True))


def _verify_der_signature(pubkey, sig_der: bytes, digest: bytes) -> bool:
    """Verify a DER-encoded ECDSA signature against ``pubkey`` and ``digest``.

    Tries the cryptography library first (most reliable), then falls back to
    pycryptodomex.  Both are standard project dependencies.
    """
    pubkey_sec = bytes(pubkey.sec())
    sig_der = bytes(sig_der)
    digest = bytes(digest)

    # --- Try cryptography library first -----------------------------------
    try:
        from cryptography.hazmat.primitives.asymmetric import ec as crypto_ec
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
        from cryptography.hazmat.primitives import hashes
        from cryptography.exceptions import InvalidSignature

        pub_key = crypto_ec.EllipticCurvePublicKey.from_encoded_point(
            crypto_ec.SECP256K1(), pubkey_sec
        )
        pub_key.verify(sig_der, digest, crypto_ec.ECDSA(Prehashed(hashes.SHA256())))
        return True
    except ImportError:
        pass
    except Exception as exc:
        logger.warning("cryptography verify failed: %s", exc)

    # --- Fallback to pycryptodomex ----------------------------------------
    try:
        from Crypto.PublicKey import EC
        from Crypto.Signature import DSS

        ec_key = EC.from_encoded_point(pubkey_sec)
        verifier = DSS.new(ec_key, "fips-186-3")
        verifier.verify(digest, sig_der)
        return True
    except ImportError:
        pass
    except Exception as exc:
        logger.warning("pycryptodomex verify failed: %s", exc)

    logger.warning("No working ECDSA verification library available")
    return False


class ToolsKeycardBenchmarkSignView(View):
    """Benchmark Keycard signing performance."""

    NUM_SAMPLES = 20

    ACCOUNT = 0

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        connector = seedkeeper_utils.init_satochip(
            self, init_card_filter=["satochip"], backend_preference="keycard"
        )
        if not connector:
            return Destination(BackStackView)

        timeout = 5.0
        network = self.settings.get_value(SettingsConstants.SETTING__NETWORK)
        coin_type = "0" if network == SettingsConstants.MAINNET else "1"
        derivation_path = f"m/84'/{coin_type}'/{self.ACCOUNT}'/0/0"
        path = format_path_string(derivation_path)

        # Get the pubkey from Keycard at the leaf path (same as Satochip signing).
        expected_pubkey = None
        try:
            expected_pubkey = _keycard_benchmark_pubkey(connector, derivation_path)
        except Exception as exc:
            logger.warning("Benchmark signing could not derive verification pubkey: %s", exc)

        # Set the derivation path for keynbr=0xFF routing.
        setattr(connector, "_last_path", path)

        durations: list[float] = []
        error: str | None = None
        sigs_verified = False
        loading = LoadingScreenThread(text=_("Benchmarking") + "\n\n\n\n\n\n")
        loading.start()
        try:
            for i in range(self.NUM_SAMPLES):
                tx_hash = os.urandom(32)
                start = time.monotonic()
                try:
                    response, sw1, sw2 = _call_with_timeout(
                        connector.card_sign_transaction_hash,
                        timeout,
                        0xFF,
                        list(tx_hash),
                        None,
                    )
                except Exception as exc:
                    logger.warning("Benchmark signing failed at sample %d: %s", i, exc)
                    error = str(exc)
                    break
                durations.append(time.monotonic() - start)
                if sw1 != 0x90 or sw2 != 0x00:
                    error = format_sw_error(sw1, sw2)
                    break
                # Verification is best-effort; Keycard's internal key derivation
                # may not match the xpub we can export, so a mismatch does not
                # abort the benchmark — just log and continue timing.
                if expected_pubkey is not None:
                    verified = _verify_der_signature(expected_pubkey, response, tx_hash)
                    if i == 0:
                        sigs_verified = verified
        finally:
            loading.stop()

        if durations and not error:
            avg = sum(durations) / len(durations)
            min_time = min(durations)
            max_time = max(durations)
            logger.info(
                "Keycard benchmark signing results: min=%.3fs avg=%.3fs max=%.3fs over %d signatures",
                min_time,
                avg,
                max_time,
                len(durations),
            )
            verify_note = _("sigs verified") if sigs_verified else _("sigs NOT verified")
            text = _format_benchmark_times(min_time, avg, max_time) + f"\n({verify_note})"
        else:
            text = error or _("Benchmark signing failed")

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Benchmark"),
            status_headline=None,
            text=text,
            show_back_button=False,
        )
        return Destination(BackStackView)


class ToolsKeycardBenchmarkMessageSignView(View):
    """Benchmark Keycard message signing performance."""

    NUM_SAMPLES = 20
    ADDRESS_STEP = 5
    ACCOUNT = 0

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        connector = seedkeeper_utils.init_satochip(
            self, init_card_filter=["satochip"], backend_preference="keycard"
        )
        if not connector:
            return Destination(BackStackView)

        timeout = 5.0
        network = self.settings.get_value(SettingsConstants.SETTING__NETWORK)
        coin_type = "0" if network == SettingsConstants.MAINNET else "1"

        durations: list[float] = []
        error: str | None = None
        sigs_verified = False
        loading = LoadingScreenThread(text=_("Benchmarking") + "\n\n\n\n\n\n")
        loading.start()
        try:
            for i in range(self.NUM_SAMPLES):
                address_index = i * self.ADDRESS_STEP
                derivation_path = f"m/84'/{coin_type}'/{self.ACCOUNT}'/0/{address_index}"
                path = format_path_string(derivation_path)

                # Get pubkey from Keycard at this leaf path for verification.
                expected_pubkey = None
                try:
                    expected_pubkey = _keycard_benchmark_pubkey(connector, derivation_path)
                except Exception as exc:
                    if i == 0:
                        logger.warning("Benchmark message signing could not derive verification pubkey: %s", exc)

                setattr(connector, "_last_path", path)
                digest = os.urandom(32)
                start = time.monotonic()
                try:
                    response, sw1, sw2, _compsig = _call_with_timeout(
                        connector.card_sign_message,
                        timeout,
                        0xFF,
                        None,
                        list(digest),
                    )
                except Exception as exc:
                    logger.warning("Benchmark message signing failed at index %d: %s", address_index, exc)
                    error = str(exc)
                    break
                durations.append(time.monotonic() - start)
                if sw1 != 0x90 or sw2 != 0x00:
                    error = format_sw_error(sw1, sw2)
                    break
                # Verification is best-effort; a mismatch does not abort the benchmark.
                if expected_pubkey is not None:
                    verified = _verify_der_signature(expected_pubkey, response, digest)
                    if i == 0:
                        sigs_verified = verified
        finally:
            loading.stop()

        if durations and not error:
            avg = sum(durations) / len(durations)
            min_time = min(durations)
            max_time = max(durations)
            logger.info(
                "Keycard benchmark message signing results: min=%.3fs avg=%.3fs max=%.3fs over %d signatures",
                min_time,
                avg,
                max_time,
                len(durations),
            )
            verify_note = _("sigs verified") if sigs_verified else _("sigs NOT verified")
            last_idx = (len(durations) - 1) * self.ADDRESS_STEP
            text = _format_benchmark_times(min_time, avg, max_time) + f"\n(0-{last_idx}, {verify_note})"
        else:
            text = error or _("Benchmark signing failed")

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Benchmark"),
            status_headline=None,
            text=text,
            show_back_button=False,
        )
        return Destination(BackStackView)


class ToolsKeycardChangePinView(View):
    def run(self):
        connector = seedkeeper_utils.init_satochip(
            self,
            init_card_filter=["satochip"],
            backend_preference="keycard",
        )
        if not connector:
            return Destination(BackStackView)

        new_pin_str = _prompt_keycard_new_pin(self, _("New PIN"))
        if new_pin_str is None:
            return Destination(BackStackView)

        new_pin = list(new_pin_str.encode("utf-8"))
        _response, sw1, sw2 = connector.card_change_PIN(0, connector.pin, new_pin)
        if sw1 == 0x90 and sw2 == 0x00:
            self.controller.Satochip_PIN = new_pin
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("PIN Updated"),
                show_back_button=False,
            )
        else:
            if sw1 == 0x63 and (sw2 & 0xF0) == 0xC0:
                seedkeeper_utils.show_incorrect_pin_warning(
                    self,
                    connector=connector,
                    sw1=sw1,
                    sw2=sw2,
                )
            else:
                self.run_screen(
                    WarningScreen,
                    title=_("Failed"),
                    status_headline=None,
                    text=_("PIN update failed"),
                    show_back_button=True,
                )
        return Destination(BackStackView)


class ToolsKeycardChangePukView(View):
    def run(self):
        connector = seedkeeper_utils.init_satochip(
            self,
            init_card_filter=["satochip"],
            backend_preference="keycard",
        )
        if not connector:
            return Destination(BackStackView)

        # The Keycard applet rejects anything other than exactly 12 digits
        # with 0x6A80, so validate locally for a clear error message.
        new_puk_str = _prompt_keycard_new_puk(self, _("New PUK"))
        if new_puk_str is None:
            return Destination(BackStackView)

        _response, sw1, sw2 = connector.card_change_PUK(0, [], list(new_puk_str.encode("utf-8")))
        if sw1 == 0x90 and sw2 == 0x00:
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("PUK Updated"),
                show_back_button=False,
            )
        else:
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=_("PUK update failed"),
                show_back_button=True,
            )
        return Destination(BackStackView)


class ToolsKeycardUnblockPinView(View):
    def run(self):
        connector = seedkeeper_utils.init_satochip(
            self,
            init_card_filter=["satochip"],
            require_pin=False,
            backend_preference="keycard",
        )
        if not connector:
            return Destination(BackStackView)

        puk_ret = seed_screens.SeedAddPassphraseScreen(
            title="PUK",
            initial_keyboard=seed_screens.SeedAddPassphraseScreen.KEYBOARD__DIGITS_BUTTON_TEXT,
        ).display()
        if "is_back_button" in puk_ret:
            return Destination(BackStackView)
        puk_str = puk_ret.get("passphrase", "")
        if len(puk_str) < 4:
            self.run_screen(
                WarningScreen,
                title=_("Invalid PUK"),
                status_headline=None,
                text=_("PUK must be at least 4 chars"),
                show_back_button=True,
            )
            return Destination(BackStackView)

        new_pin_str = _prompt_keycard_new_pin(self, _("New PIN"))
        if new_pin_str is None:
            return Destination(BackStackView)

        _response, sw1, sw2 = connector.card_unblock_PIN(
            0,
            list(puk_str.encode("utf-8")),
            list(new_pin_str.encode("utf-8")),
        )
        if sw1 == 0x90 and sw2 == 0x00:
            self.controller.Satochip_PIN = list(new_pin_str.encode("utf-8"))
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("PIN Unblocked"),
                show_back_button=False,
            )
        else:
            if sw1 == 0x63 and (sw2 & 0xF0) == 0xC0:
                seedkeeper_utils.show_incorrect_pin_warning(
                    self,
                    connector=connector,
                    sw1=sw1,
                    sw2=sw2,
                )
            else:
                self.run_screen(
                    WarningScreen,
                    title=_("Failed"),
                    status_headline=None,
                    text=_("PIN unblock failed"),
                    show_back_button=True,
                )
        return Destination(BackStackView)


class ToolsKeycardSetNameView(View):
    def run(self):
        connector = seedkeeper_utils.init_satochip(
            self,
            init_card_filter=["satochip"],
            backend_preference="keycard",
        )
        if not connector:
            return Destination(BackStackView)

        ret = seed_screens.SeedAddPassphraseScreen(title=_("New Name")).display()
        if "is_back_button" in ret:
            return Destination(BackStackView)
        label = ret.get("passphrase", "")

        _response, sw1, sw2 = connector.card_set_label(label)
        if sw1 == 0x90 and sw2 == 0x00:
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("Name Updated"),
                show_back_button=False,
            )
        else:
            if sw1 == 0x63 and (sw2 & 0xF0) == 0xC0:
                seedkeeper_utils.show_incorrect_pin_warning(
                    self,
                    connector=connector,
                    sw1=sw1,
                    sw2=sw2,
                )
            else:
                self.run_screen(
                    WarningScreen,
                    title=_("Failed"),
                    status_headline=None,
                    text=_("Name update failed"),
                    show_back_button=True,
                )
        return Destination(BackStackView)


class ToolsKeycardRemoveSeedView(View):
    def run(self):
        connector = seedkeeper_utils.init_satochip(
            self,
            init_card_filter=["satochip"],
            backend_preference="keycard",
        )
        if not connector:
            return Destination(BackStackView)

        ret = self.run_screen(
            DireWarningScreen,
            title=_("Warning"),
            status_headline=None,
            text=_("Remove key from card?"),
            show_back_button=True,
            button_data=[ButtonOption("Remove")],
        )
        if ret == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        _response, sw1, sw2 = connector.card_remove_key()
        if sw1 == 0x90 and sw2 == 0x00:
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("Seed Removed"),
                show_back_button=False,
            )
        else:
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=_("Remove seed failed"),
                show_back_button=True,
            )
        return Destination(BackStackView)


class ToolsKeycardFactoryResetView(View):
    def run(self):
        connector = seedkeeper_utils.init_satochip(
            self,
            init_card_filter=["satochip"],
            backend_preference="keycard",
        )
        if not connector:
            return Destination(BackStackView)

        ret = self.run_screen(
            DireWarningScreen,
            title=_("Warning"),
            status_headline=None,
            text=_("Factory reset without backup loses funds."),
            show_back_button=True,
            button_data=[ButtonOption("Reset")],
        )
        if ret == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        _response, sw1, sw2 = connector.card_reset_factory()
        if sw1 == 0x90 and sw2 == 0x00:
            self.controller.Satochip_PIN = None
            self.controller.Satochip_Connector = None
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("Card Factory Reset"),
                show_back_button=False,
            )
        else:
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=_("Factory reset failed"),
                show_back_button=True,
            )
        return Destination(BackStackView)


class ToolsSatochipLoadPsbtView(View):
    def run(self):
        from seedsigner.models.psbt_framing import parse_psbt
        from seedsigner.models.psbt_parser import InvalidPSBTError
        from seedsigner.views.psbt_views import PSBTSelectSeedView, refusal_destination

        # Reset microSD PSBT context before prompting the user.
        self.controller.psbt_from_microsd = False
        self.controller.psbt_microsd_save_path = None
        self.controller.psbt_microsd_seed_warning_shown = False

        if len(self.controller.storage.seeds) > 0:
            ret = self.run_screen(
                WarningScreen,
                title=_("WARNING"),
                status_headline=None,
                text=_("These tools load data from the microSD card and may expose loaded secrets."),
                show_back_button=True,
                button_data=[ButtonOption("Continue")],
            )
            if ret == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)
            self.controller.psbt_microsd_seed_warning_shown = True

        psbt_dir = MicroSD.get_microsd_dir() / "psbt"
        try:
            psbt_dir.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            logger.exception("Failed to access PSBT directory", exc_info=e)
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=str(e),
                show_back_button=False,
                button_data=[ButtonOption("OK")],
            )
            return Destination(BackStackView)

        psbt_files = sorted(
            [
                p
                for p in psbt_dir.iterdir()
                if p.is_file() and not p.name.startswith(".") and p.suffix.lower() == ".psbt"
            ],
            key=lambda p: p.name.lower(),
        )

        if not psbt_files:
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=_("No PSBT files found in psbt/."),
                show_back_button=False,
                button_data=[ButtonOption("OK")],
            )
            return Destination(BackStackView)

        button_data = [ButtonOptionWithoutTranslation(path.name) for path in psbt_files]
        selected = self.run_screen(
            ButtonListScreen,
            title=_("Select PSBT"),
            is_button_text_centered=False,
            button_data=button_data,
        )

        if selected == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        selected_path = psbt_files[selected]
        try:
            psbt_data = selected_path.read_bytes()
            psbt = parse_psbt(psbt_data)
        except InvalidPSBTError as e:
            # Readable, but its framing is refused (see psbt_framing).
            logger.info("Refusing psbt from microSD: %s (%s)", e, e.code)
            return refusal_destination(e)
        except Exception as e:
            logger.exception("Failed to load PSBT from microSD", exc_info=e)
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=str(e),
                show_back_button=False,
                button_data=[ButtonOption("OK")],
            )
            return Destination(ToolsSatochipLoadPsbtView)

        self.controller.psbt = psbt
        self.controller.psbt_parser = None
        self.controller.psbt_seed = None
        self.controller.psbt_sign_with_satochip = False
        self.controller.psbt_from_microsd = True
        self.controller.psbt_microsd_save_path = selected_path

        # The device has no RTC, so it cannot ask what today is. The file's mtime
        # was written by a machine that did have a clock, which makes it a usable
        # stand-in for "roughly now" when judging how far out an nLockTime sits.
        # Only ever used to raise a warning, never to suppress one -- see
        # PSBTParser._check_far_future_locktime.
        try:
            self.controller.psbt_source_time = int(selected_path.stat().st_mtime)
        except Exception:
            self.controller.psbt_source_time = None

        return Destination(PSBTSelectSeedView, skip_current_view=True)

class ToolsSatochipAdvancedView(View):
    ENABLE_2FA = ButtonOption("Enable 2FA")
    BENCHMARK = ButtonOption("Benchmark Signing")
    BENCHMARK_MESSAGE = ButtonOption("Benchmark Message Signing")
    BIAS_TEST = ButtonOption("Check signing bias")

    def run(self):
        button_data = [self.ENABLE_2FA, self.BENCHMARK, self.BENCHMARK_MESSAGE, self.BIAS_TEST]
        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Satochip Advanced"),
            is_button_text_centered=False,
            button_data=button_data,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.ENABLE_2FA:
            return Destination(ToolsSatochipEnable2FAView)

        elif button_data[selected_menu_num] == self.BENCHMARK:
            return Destination(ToolsSatochipBenchmarkSignView)

        elif button_data[selected_menu_num] == self.BENCHMARK_MESSAGE:
            return Destination(ToolsSatochipBenchmarkMessageSignView)

        elif button_data[selected_menu_num] == self.BIAS_TEST:
            from seedsigner.views.satochip_bias import ToolsSatochipBiasCheckView
            return Destination(ToolsSatochipBiasCheckView)

class ToolsSatochipBenchmarkSignView(View):
    """Benchmark Satochip signing performance."""

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satochip"])
        if not connector:
            return Destination(BackStackView)

        timeout = 5.0
        durations: list[float] = []
        loading = LoadingScreenThread(text=_("Benchmarking") + "\n\n\n\n\n\n")
        loading.start()
        for _unused in range(20):
            tx_hash = os.urandom(32)
            start = time.monotonic()
            try:
                _call_with_timeout(
                    connector.card_sign_transaction_hash,
                    timeout,
                    0xFF,
                    list(tx_hash),
                    None,
                )
                durations.append(time.monotonic() - start)
            except Exception as e:
                logger.warning("Benchmark signing failed: %s", e)
        loading.stop()

        if durations:
            avg = sum(durations) / len(durations)
            min_time = min(durations)
            max_time = max(durations)
            logger.info(
                "Benchmark signing results: min=%.3fs avg=%.3fs max=%.3fs over %d signatures",
                min_time,
                avg,
                max_time,
                len(durations),
            )
            text = _format_benchmark_times(min_time, avg, max_time)
        else:
            text = _("Benchmark signing failed")

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Benchmark"),
            status_headline=None,
            text=text,
            show_back_button=False,
        )
        return Destination(BackStackView)


class ToolsSatochipBenchmarkMessageSignView(View):
    """Benchmark Satochip message signing performance."""

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satochip"])
        if not connector:
            return Destination(BackStackView)

        timeout = 5.0
        network = self.settings.get_value(SettingsConstants.SETTING__NETWORK)
        coin_type = "0" if network == SettingsConstants.MAINNET else "1"
        derivation_path = f"m/84'/{coin_type}'/0'/0/0"
        path = format_path_string(derivation_path)

        durations: list[float] = []
        error: str | None = None
        loading = LoadingScreenThread(text=_("Benchmarking") + "\n\n\n\n\n\n")
        loading.start()
        try:
            try:
                key, _unused = _get_extended_key(connector, path)
            except Exception as exc:
                logger.warning("Benchmark message signing failed: %s", exc)
                error = str(exc)
            else:
                for _unused in range(20):
                    message = os.urandom(16).hex()
                    start = time.monotonic()
                    try:
                        _call_with_timeout(
                            connector.card_sign_message,
                            timeout,
                            0xFF,
                            key,
                            message,
                        )
                    except Exception as exc:
                        logger.warning("Benchmark message signing failed: %s", exc)
                        error = str(exc)
                        break
                    else:
                        durations.append(time.monotonic() - start)
        finally:
            loading.stop()

        if durations:
            avg = sum(durations) / len(durations)
            min_time = min(durations)
            max_time = max(durations)
            logger.info(
                "Benchmark message signing results: min=%.3fs avg=%.3fs max=%.3fs over %d signatures",
                min_time,
                avg,
                max_time,
                len(durations),
            )
            text = _format_benchmark_times(min_time, avg, max_time)
        else:
            text = error or _("Benchmark signing failed")

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Benchmark"),
            status_headline=None,
            text=text,
            show_back_button=False,
        )
        return Destination(BackStackView)


class ToolsSatochipImportSeedView(View):
    SCAN_SEED = ButtonOption("Scan a seed", SeedSignerIconConstants.QRCODE)
    TYPE_12WORD = ButtonOption("Enter 12-word seed", FontAwesomeIconConstants.KEYBOARD, return_data=12)
    TYPE_15WORD = ButtonOption("Enter 15-word seed", FontAwesomeIconConstants.KEYBOARD, return_data=15)
    TYPE_18WORD = ButtonOption("Enter 18-word seed", FontAwesomeIconConstants.KEYBOARD, return_data=18)
    TYPE_21WORD = ButtonOption("Enter 21-word seed", FontAwesomeIconConstants.KEYBOARD, return_data=21)
    TYPE_24WORD = ButtonOption("Enter 24-word seed", FontAwesomeIconConstants.KEYBOARD, return_data=24)
    TYPE_ELECTRUM = ButtonOption("Enter Electrum seed", FontAwesomeIconConstants.KEYBOARD)
    TYPE_SLIP39 = ButtonOption("SLIP-39 Shares", FontAwesomeIconConstants.KEYBOARD)
    IMPORT_SEEDKEEPER = ButtonOption("From SeedKeeper", FontAwesomeIconConstants.LOCK)
    CREATE = ButtonOption(" Create a seed", SeedSignerIconConstants.PLUS)

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread
        backend_preference = getattr(self.controller, "smartcard_backend_preference", None)
        Satochip_Connector = seedkeeper_utils.init_satochip(
            self,
            init_card_filter=["satochip"],
            allow_unseeded=True,
            backend_preference=backend_preference,
        )

        if not Satochip_Connector:
            return Destination(BackStackView)

        # Prevent reseeding an already-initialized card. Attempting to import a new
        # seed into a seeded Satochip results in a generic failure. Instead, check
        # the card's status up front and inform the user so they can take
        # appropriate action (like resetting the card) before proceeding.
        _resp, _sw1, _sw2, status = Satochip_Connector.card_get_status()
        if status.get("is_seeded"):
            card_name = "Keycard" if getattr(Satochip_Connector, "is_keycard_backend", False) else "Satochip"
            self.run_screen(
                WarningScreen,
                title=_("Already Seeded"),
                status_headline=None,
                text=_("{} card already contains a seed.").format(card_name),
                show_back_button=False,
            )
            return Destination(BackStackView)

        seeds = self.controller.storage.seeds
        button_data = []
        for seed in seeds:
            button_str = seed.get_fingerprint(self.settings.get_value(SettingsConstants.SETTING__NETWORK))
            button_data.append(ButtonOption(button_str, SeedSignerIconConstants.FINGERPRINT))
        
        seed_lengths = self.settings.get_value(SettingsConstants.SETTING__SEED_WORD_LENGTHS)
        options = {
            12: self.TYPE_12WORD,
            15: self.TYPE_15WORD,
            18: self.TYPE_18WORD,
            21: self.TYPE_21WORD,
            24: self.TYPE_24WORD,
        }
        button_data = button_data + [self.SCAN_SEED] + [options[l] for l in seed_lengths]
        if self.settings.get_value(SettingsConstants.SETTING__SMARTCARD_SUPPORT) == SettingsConstants.OPTION__ENABLED:
            button_data.append(self.IMPORT_SEEDKEEPER)
        if self.settings.get_value(SettingsConstants.SETTING__SLIP39_SEEDS) == SettingsConstants.OPTION__ENABLED:
            button_data.append(self.TYPE_SLIP39)
        button_data.append(self.CREATE)
        if self.settings.get_value(SettingsConstants.SETTING__ELECTRUM_SEEDS) == SettingsConstants.OPTION__ENABLED:
            button_data.append(self.TYPE_ELECTRUM)
        
        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Seed to Import"),
            button_data=button_data,
            is_button_text_centered=False,
            is_bottom_list=True,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        # Most of the options require us to go through a side flow(s) before we can
        # continue to the address explorer. Set the Controller-level flow so that it
        # knows to re-route us once the side flow is complete.        
        self.controller.resume_main_flow = self.controller.FLOW__SATOCHIP_IMPORT_SEED

        if len(seeds) > 0 and selected_menu_num < len(seeds):
            # User selected one of the n seeds
            if isinstance(seeds[selected_menu_num], XprvSeed):
                self.run_screen(
                    WarningScreen,
                    title=_("Unsupported"),
                    status_headline=None,
                    text=_("xprv cannot init Satochip.\nUse BIP39, SLIP39, or Electrum."),
                    show_back_button=False,
                )
                return Destination(BackStackView)

            try:
                self.loading_screen = LoadingScreenThread(text=_("Importing Secret") + "\n\n\n\n\n\n")
                self.loading_screen.start()

                result = Satochip_Connector.card_bip32_import_seed(seeds[selected_menu_num].seed_bytes)
                if getattr(Satochip_Connector, "is_keycard_backend", False):
                    # KeycardSatochipConnector.card_bip32_import_seed returns
                    # ([], sw1, sw2).
                    _resp, sw1, sw2 = result
                    if (sw1, sw2) != (0x90, 0x00):
                        if (sw1, sw2) == (0x69, 0x85):
                            raise ValueError(
                                _("Keycard blocked seed import (SW=6985).\n"
                                "Try Factory Reset Card, then retry import.")
                            )
                        raise ValueError(_("Import failed with SW={}{}").format(f"{sw1:02X}", f"{sw2:02X}"))
                elif result is None:
                    # pysatochip's CardConnector returns the authentikey on
                    # success and None otherwise; it raises CardError itself for
                    # 9C17 (already seeded) and 9C0F (invalid parameter).
                    raise ValueError(_("Import failed"))

                _status_resp, status_sw1, status_sw2, post_status = Satochip_Connector.card_get_status()
                if (status_sw1, status_sw2) != (0x90, 0x00):
                    raise ValueError(_("Status check failed with SW={}{}").format(f"{status_sw1:02X}", f"{status_sw2:02X}"))

                if not (post_status.get("is_seeded") or post_status.get("key_initialized")):
                    raise ValueError(_("Card did not report a seeded key after import"))

                self.loading_screen.stop()

                logger.info("Seed Successfully Imported")
                self.run_screen(
                    LargeIconStatusScreen,
                    title=_("Success"),
                    status_headline=None,
                    text=_("Seed Imported"),
                    show_back_button=False,
                )
            except Exception as e:
                self.loading_screen.stop()
                logger.exception("Satochip Import Failed: %s", e)
                error_text = str(e) or _("Seed Import Failed")
                if len(error_text) > 120:
                    error_text = error_text[:120]
                self.run_screen(
                    WarningScreen,
                    title=_("Failed"),
                    status_headline=None,
                    text=error_text,
                    show_back_button=False,
                )

        elif button_data[selected_menu_num] == self.SCAN_SEED:
            from seedsigner.views.scan_views import ScanSeedQRView
            return Destination(ScanSeedQRView)

        elif button_data[selected_menu_num] in [self.TYPE_12WORD, self.TYPE_15WORD, self.TYPE_18WORD, self.TYPE_21WORD, self.TYPE_24WORD]:
            from seedsigner.views.seed_views import SeedMnemonicEntryView
            self.controller.storage.init_pending_mnemonic(num_words=button_data[selected_menu_num].return_data)
            return Destination(SeedMnemonicEntryView)
        elif button_data[selected_menu_num] == self.IMPORT_SEEDKEEPER:
            return Destination(SeedKeeperSelectView)
        elif button_data[selected_menu_num] == self.TYPE_SLIP39:
            return Destination(SeedSlip39MnemonicStartView)
        elif button_data[selected_menu_num] == self.CREATE:
            from seedsigner.views.tools_views import ToolsMenuView
            return Destination(ToolsMenuView, view_args={"include_password_generator": False})
        elif button_data[selected_menu_num] == self.TYPE_ELECTRUM:
            return Destination(SeedElectrumMnemonicStartView)
        
        return Destination(BackStackView)

class ToolsSatochipEnable2FAView(View):
    def run(self):
        from os import urandom
        from seedsigner.gui.screens.screen import LoadingScreenThread, QRDisplayScreen
        from seedsigner.models.encode_qr import GenericStaticQrEncoder

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satochip"])

        if not Satochip_Connector:
            return Destination(BackStackView)

        # init_satochip() already called card_get_status(), which populates needs_2FA.
        if getattr(Satochip_Connector, "needs_2FA", False):
            self.run_screen(
                WarningScreen,
                title=_("Already Enabled"),
                status_headline=None,
                text=_("2FA is already enabled on this card."),
                show_back_button=False,
            )
            return Destination(BackStackView)

        # Enabling 2FA cannot be undone from SeedSigner (there is no UI for
        # card_reset_2FA_key), so require an explicit confirmation with the lockout
        # risk spelled out before generating or writing any key.
        confirm = self.run_screen(
            WarningScreen,
            title=_("Enable 2FA?"),
            status_headline=None,
            text=_("Signing will require a code from your phone app. Losing it can lock you out."),
            show_back_button=False,
            button_data=[ButtonOption("Enable"), ButtonOption("Cancel")],
        )
        if confirm != 0:
            return Destination(BackStackView)

        key = urandom(20)
        # Avoid logging the 2FA key value
        logger.info("2FA key generated")

        try:
            self.run_screen(
                WarningScreen,
                title=_("Warning"),
                status_headline=None,
                text=_("Scan with the Satochip 2FA app before proceeding.\nYou will not see this code again."),
                show_back_button=False,
            )

            qr_encoder = GenericStaticQrEncoder(data=binascii.hexlify(key).decode())

            # Back on the QR screen aborts before anything is written to the card.
            if self.run_screen(
                QRDisplayScreen,
                qr_encoder=qr_encoder,
                cancel_on_back=True,
            ) == RET_CODE__BACK_BUTTON:
                return self._show_2fa_cancelled()

            # Final gate immediately before the irreversible write.
            confirm = self.run_screen(
                WarningScreen,
                title=_("Confirm"),
                status_headline=None,
                text=_("You scanned the pairing code. Enable 2FA on this card?"),
                show_back_button=False,
                button_data=[ButtonOption("Enable"), ButtonOption("Cancel")],
            )
            if confirm != 0:
                return self._show_2fa_cancelled()

            with LoadingScreenThread(text=_("Enabling 2FA") + "\n\n\n\n\n\n"):
                Satochip_Connector.card_set_2FA_key(key, 0)

            logger.info("Success: 2FA Key Imported and Enabled")
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("2FA Enabled"),
                show_back_button=False,
            )
        except Exception as e:
            logger.info("Enable 2fa failed:", str(e))
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=_("Enable 2FA Failed"),
                show_back_button=False,
            )

        return Destination(BackStackView)

    def _show_2fa_cancelled(self):
        self.run_screen(
            WarningScreen,
            title=_("Cancelled"),
            status_headline=None,
            text=_("2FA was not enabled. Remove the code from your phone app if you added it."),
            show_back_button=False,
        )
        return Destination(BackStackView)


class SatochipExportXpubSigTypeView(View):
    SINGLE_SIG = ButtonOption(_("Single Sig"), return_data=SettingsConstants.SINGLE_SIG)
    MULTISIG = ButtonOption(_("Multisig"), return_data=SettingsConstants.MULTISIG)

    def run(self):
        sig_types = self.settings.get_value(SettingsConstants.SETTING__SIG_TYPES)
        if len(sig_types) == 1:
            return Destination(
                SatochipExportXpubScriptTypeView,
                view_args=dict(sig_type=sig_types[0]),
                skip_current_view=True,
            )

        button_data = [self.SINGLE_SIG, self.MULTISIG]

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Export Xpub"),
            button_data=button_data,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        return Destination(
            SatochipExportXpubScriptTypeView,
            view_args=dict(sig_type=button_data[selected_menu_num].return_data),
        )


class SatochipExportXpubScriptTypeView(View):
    def __init__(self, sig_type: str, script_type: str = None):
        super().__init__()
        self.sig_type = sig_type
        self.script_type = script_type

    def run(self):
        Satochip_Connector = seedkeeper_utils.init_satochip(
            self, init_card_filter=["satochip"], require_pin=False
        )
        if not Satochip_Connector:
            return Destination(BackStackView)

        status = Satochip_Connector.card_get_status()[3]
        schnorr_supported = status.get("feature_schnorr_policy") == 0

        button_data = []
        for script_type, display_name in SettingsConstants.ALL_SCRIPT_TYPES:
            if script_type in self.settings.get_value(SettingsConstants.SETTING__SCRIPT_TYPES):
                if script_type == SettingsConstants.TAPROOT and not schnorr_supported:
                    continue
                button_data.append(ButtonOption(display_name, return_data=script_type))

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Export Xpub"),
            is_button_text_centered=False,
            button_data=button_data,
            is_bottom_list=True,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        script_type = button_data[selected_menu_num].return_data
        if script_type == SettingsConstants.CUSTOM_DERIVATION:
            return Destination(
                SatochipExportXpubCustomDerivationView,
                view_args=dict(sig_type=self.sig_type, script_type=script_type),
            )
        if (
            self.settings.get_value(SettingsConstants.SETTING__ACCOUNT_PROMPT)
            == SettingsConstants.OPTION__ENABLED
        ):
            return Destination(
                AccountNumberView,
                view_args=dict(next_view_cls=SatochipExportXpubCoordinatorView, next_view_args=dict(sig_type=self.sig_type, script_type=script_type)),
            )
        return Destination(
            SatochipExportXpubCoordinatorView,
            view_args=dict(sig_type=self.sig_type, script_type=script_type),
        )


class SatochipExportXpubCustomDerivationView(View):
    def __init__(self, sig_type: str, script_type: str):
        super().__init__()
        self.sig_type = sig_type
        self.script_type = script_type
        self.custom_derivation_path = "m/"

    def run(self):
        ret = self.run_screen(
            seed_screens.SeedExportXpubCustomDerivationScreen,
            initial_value=self.custom_derivation_path,
        )

        if ret == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        return Destination(
            SatochipExportXpubCoordinatorView,
            view_args=dict(sig_type=self.sig_type, script_type=self.script_type, custom_derivation=ret),
        )


class SatochipExportXpubCoordinatorView(View):
    def __init__(self, sig_type: str, script_type: str, custom_derivation: str = "", account: int = 0):
        super().__init__()
        self.sig_type = sig_type
        self.script_type = script_type
        self.custom_derivation = custom_derivation
        self.account = account

    def run(self):
        if len(self.settings.get_value(SettingsConstants.SETTING__XPUB_QR_FORMAT)) == 1:
            # Nothing to select; skip this screen
            return Destination(
                SatochipExportXpubWarningView,
                view_args=dict(
                    sig_type=self.sig_type,
                    script_type=self.script_type,
                    coordinator=self.settings.get_value(SettingsConstants.SETTING__XPUB_QR_FORMAT)[0],
                    custom_derivation=self.custom_derivation,
                    coordinator_label="",
                    account=self.account,
                ),
                skip_current_view=True,
            )

        button_data = []
        for display_name, setting_option in zip(self.settings.get_multiselect_value_display_names(SettingsConstants.SETTING__XPUB_QR_FORMAT), self.settings.get_value(SettingsConstants.SETTING__XPUB_QR_FORMAT)):
            button_data.append(ButtonOption(display_name, return_data=setting_option))

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Xpub QR Format"),
            is_button_text_centered=False,
            button_data=button_data,
            is_bottom_list=True,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        coordinator = button_data[selected_menu_num].return_data
        return Destination(
            SatochipExportXpubWarningView,
            view_args=dict(
                sig_type=self.sig_type,
                script_type=self.script_type,
                coordinator=coordinator,
                custom_derivation=self.custom_derivation,
                coordinator_label="",
                account=self.account,
            ),
        )


class SatochipExportXpubWarningView(View):
    def __init__(self, sig_type: str, script_type: str, coordinator: str, custom_derivation: str, coordinator_label: str, account: int = 0):
        super().__init__()
        self.sig_type = sig_type
        self.script_type = script_type
        self.coordinator = coordinator
        self.custom_derivation = custom_derivation
        self.coordinator_label = coordinator_label
        self.account = account

    def run(self):
        destination = Destination(
            SatochipExportXpubDetailsView,
            view_args=dict(
                sig_type=self.sig_type,
                script_type=self.script_type,
                coordinator=self.coordinator,
                custom_derivation=self.custom_derivation,
                coordinator_label=self.coordinator_label,
                account=self.account,
            ),
            skip_current_view=True,
        )

        if self.settings.get_value(SettingsConstants.SETTING__PRIVACY_WARNINGS) == SettingsConstants.OPTION__DISABLED:
            return destination

        selected_menu_num = self.run_screen(
            WarningScreen,
            status_headline=_("Privacy Leak!"),
            text=_("Xpub can be used to view all future transactions."),
        )

        if selected_menu_num == 0:
            return destination

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)


class SatochipExportXpubDetailsView(View):
    def __init__(self, sig_type: str, script_type: str, coordinator: str, custom_derivation: str, coordinator_label: str, account: int = 0):
        super().__init__()
        self.sig_type = sig_type
        self.script_type = script_type
        self.coordinator = coordinator
        self.custom_derivation = custom_derivation
        self.coordinator_label = coordinator_label
        self.account = account

    def run(self):
        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satochip"])
        if not Satochip_Connector:
            return Destination(BackStackView)

        if self.script_type == SettingsConstants.CUSTOM_DERIVATION:
            derivation_path = self.custom_derivation
        else:
            derivation_path = embit_utils.get_standard_derivation_path(
                network=self.settings.get_value(SettingsConstants.SETTING__NETWORK),
                wallet_type=self.sig_type,
                script_type=self.script_type,
                account=self.account,
            )

        network = self.settings.get_value(SettingsConstants.SETTING__NETWORK)
        is_mainnet = network == SettingsConstants.MAINNET

        if self.sig_type == SettingsConstants.MULTISIG:
            if self.script_type == SettingsConstants.NATIVE_SEGWIT:
                xtype = "p2wsh"
            elif self.script_type == SettingsConstants.NESTED_SEGWIT:
                xtype = "p2wsh-p2sh"
            elif self.script_type == SettingsConstants.LEGACY_P2PKH:
                xtype = "standard"
            else:
                xtype = "p2wsh"
        else:
            if self.script_type == SettingsConstants.NATIVE_SEGWIT:
                xtype = "p2wpkh"
            elif self.script_type == SettingsConstants.NESTED_SEGWIT:
                xtype = "p2wpkh-p2sh"
            elif self.script_type == SettingsConstants.LEGACY_P2PKH:
                xtype = "standard"
            elif self.script_type == SettingsConstants.TAPROOT:
                xtype = "standard"
            else:
                xtype = "p2wpkh"
        from seedsigner.gui.screens.screen import LoadingScreenThread
        loading = LoadingScreenThread(text=_("Exporting xpub..."))
        loading.start()
        try:
            xpub_base58 = Satochip_Connector.card_bip32_get_xpub(derivation_path, xtype, is_mainnet)
            master_xpub = Satochip_Connector.card_bip32_get_xpub("", xtype, is_mainnet)
        except Exception as e:
            loading.stop()
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=str(e),
            )
            return Destination(BackStackView)
        finally:
            loading.stop()

        fingerprint = HDKey.from_string(master_xpub).my_fingerprint
        fingerprint_hex = hexlify(fingerprint).decode("utf-8")

        if self.sig_type == SettingsConstants.SINGLE_SIG:
            # Build descriptor and store for address explorer
            if self.script_type == SettingsConstants.NATIVE_SEGWIT:
                desc_str = f"wpkh({xpub_base58}/{{0,1}}/*)"
            elif self.script_type == SettingsConstants.NESTED_SEGWIT:
                desc_str = f"sh(wpkh({xpub_base58}/{{0,1}}/*))"
            elif self.script_type == SettingsConstants.LEGACY_P2PKH:
                desc_str = f"pkh({xpub_base58}/{{0,1}}/*)"
            elif self.script_type == SettingsConstants.TAPROOT:
                desc_str = f"tr({xpub_base58}/{{0,1}}/*)"
            else:
                desc_str = f"wpkh({xpub_base58}/{{0,1}}/*)"

            self.controller.multisig_wallet_descriptor = Descriptor.from_string(desc_str)

        selected_menu_num = self.run_screen(
            seed_screens.SeedExportXpubDetailsScreen,
            fingerprint=fingerprint_hex,
            derivation_path=derivation_path,
            xpub=xpub_base58,
        )

        if selected_menu_num != 0:
            return Destination(BackStackView)

        return Destination(
            SatochipExportXpubQRDisplayView,
            view_args=dict(
                xpub=xpub_base58,
                derivation_path=derivation_path,
                script_type=self.script_type,
                coordinator=self.coordinator,
                coordinator_label=self.coordinator_label,
                fingerprint=fingerprint_hex,
                sig_type=self.sig_type,
            ),
        )


class SatochipExportXpubQRDisplayView(View):
    def __init__(
        self,
        xpub: str,
        derivation_path: str,
        script_type: str,
        coordinator: str,
        coordinator_label: str = "",
        fingerprint: str = "",
        sig_type: str = SettingsConstants.SINGLE_SIG,
    ):
        super().__init__()
        self.xpub = xpub
        self.derivation_path = derivation_path
        self.script_type = script_type
        self.coordinator = coordinator
        self.coordinator_label = coordinator_label
        self.fingerprint = fingerprint
        self.sig_type = sig_type

    # The xpub comes from the card rather than an in-memory seed, so
    # SpecterLegacyXPubQrEncoder (which derives it via prep_xpub()) cannot be used here.
    # This is its same "pXofY" part-splitting on top of BaseSimpleAnimatedQREncoder, which
    # supplies the QR image methods (part_to_image/next_part_image) that QRDisplayScreen's
    # display thread requires -- a standalone class without them crashes the thread and
    # leaves the screen blank.
    class _SpecterEncoder(BaseSimpleAnimatedQREncoder):
        def __init__(self, xpubstring: str, qr_density: str):
            self.xpubstring = xpubstring
            self.qr_density = qr_density
            super().__post_init__()

        @property
        def qr_max_fragment_size(self):
            density_mapping = {
                SettingsConstants.DENSITY__LOW: 40,
                SettingsConstants.DENSITY__MEDIUM: 65,
                SettingsConstants.DENSITY__HIGH: 90,
            }
            return density_mapping.get(self.qr_density, 65)

        def _create_parts(self):
            start = 0
            stop = self.qr_max_fragment_size
            qr_cnt = ((len(self.xpubstring) - 1) // self.qr_max_fragment_size) + 1
            if qr_cnt == 1:
                self.parts.append(self.xpubstring[start:stop])
            cnt = 0
            while cnt < qr_cnt and qr_cnt != 1:
                part = "p" + str(cnt + 1) + "of" + str(qr_cnt) + " " + self.xpubstring[start:stop]
                self.parts.append(part)
                start = start + self.qr_max_fragment_size
                stop = stop + self.qr_max_fragment_size
                if stop > len(self.xpubstring):
                    stop = len(self.xpubstring)
                cnt += 1

    def run(self):
        from seedsigner.gui.screens.screen import QRDisplayScreen
        from seedsigner.models.encode_qr import GenericStaticQrEncoder
        xpubstring = f"[{self.fingerprint}{self.derivation_path[1:]}]{self.xpub}"

        if self.coordinator == SettingsConstants.XPUB_QR_FORMAT__SPECTER_LEGACY:
            encoder = self._SpecterEncoder(xpubstring, self.settings.get_value(SettingsConstants.SETTING__QR_DENSITY))
        else:
            encoder = GenericStaticQrEncoder(data=xpubstring)

        self.run_screen(
            QRDisplayScreen,
            qr_encoder=encoder,
        )

        if self.sig_type == SettingsConstants.SINGLE_SIG:
            return Destination(
                SeedExportXpubVerifyAddressView,
                view_args=dict(
                    seed=None,
                    derivation_path=self.derivation_path,
                    script_type=self.script_type,
                    sig_type=self.sig_type,
                    coordinator_label=self.coordinator_label,
                ),
                skip_current_view=True,
            )

        return Destination(MainMenuView)


class SatochipLoadDescriptorScriptTypeView(View):
    def __init__(self, script_type: str = None):
        super().__init__()
        self.script_type = script_type

    def run(self):
        Satochip_Connector = seedkeeper_utils.init_satochip(
            self, init_card_filter=["satochip"], require_pin=False
        )
        if not Satochip_Connector:
            return Destination(BackStackView)

        status = Satochip_Connector.card_get_status()[3]
        schnorr_supported = status.get("feature_schnorr_policy") == 0

        button_data = []
        for script_type, display_name in SettingsConstants.ALL_SCRIPT_TYPES:
            if script_type in self.settings.get_value(SettingsConstants.SETTING__SCRIPT_TYPES):
                if script_type == SettingsConstants.TAPROOT and not schnorr_supported:
                    continue
                button_data.append(ButtonOption(display_name, return_data=script_type))

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Load Descriptor"),
            is_button_text_centered=False,
            button_data=button_data,
            is_bottom_list=True,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        script_type = button_data[selected_menu_num].return_data
        if script_type == SettingsConstants.CUSTOM_DERIVATION:
            return Destination(SatochipLoadDescriptorCustomDerivationView, view_args=dict(script_type=script_type))
        if self.settings.get_value(SettingsConstants.SETTING__ACCOUNT_PROMPT) == SettingsConstants.OPTION__ENABLED:
            return Destination(AccountNumberView, view_args=dict(next_view_cls=SatochipLoadDescriptorDetailsView, next_view_args=dict(script_type=script_type)))
        return Destination(SatochipLoadDescriptorDetailsView, view_args=dict(script_type=script_type))


class SatochipLoadDescriptorCustomDerivationView(View):
    def __init__(self, script_type: str):
        super().__init__()
        self.script_type = script_type
        self.custom_derivation_path = "m/"

    def run(self):
        ret = self.run_screen(
            seed_screens.SeedExportXpubCustomDerivationScreen,
            initial_value=self.custom_derivation_path,
        )

        if ret == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        return Destination(
            SatochipLoadDescriptorDetailsView,
            view_args=dict(script_type=self.script_type, custom_derivation=ret),
        )


class SatochipLoadDescriptorDetailsView(View):
    def __init__(self, script_type: str, custom_derivation: str = "", account: int = 0):
        super().__init__()
        self.script_type = script_type
        self.custom_derivation = custom_derivation
        self.account = account

    def run(self):
        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satochip"])
        if not Satochip_Connector:
            return Destination(BackStackView)

        if self.script_type == SettingsConstants.CUSTOM_DERIVATION:
            derivation_path = self.custom_derivation
        else:
            derivation_path = embit_utils.get_standard_derivation_path(
                network=self.settings.get_value(SettingsConstants.SETTING__NETWORK),
                wallet_type=SettingsConstants.SINGLE_SIG,
                script_type=self.script_type,
                account=self.account,
            )

        network = self.settings.get_value(SettingsConstants.SETTING__NETWORK)
        is_mainnet = network == SettingsConstants.MAINNET
        if self.script_type == SettingsConstants.NATIVE_SEGWIT:
            xtype = "p2wpkh"
        elif self.script_type == SettingsConstants.NESTED_SEGWIT:
            xtype = "p2wpkh-p2sh"
        elif self.script_type == SettingsConstants.LEGACY_P2PKH:
            xtype = "standard"
        elif self.script_type == SettingsConstants.TAPROOT:
            xtype = "standard"
        else:
            xtype = "p2wpkh"
        from seedsigner.gui.screens.screen import LoadingScreenThread
        loading = LoadingScreenThread(text=_("Exporting xpub..."))
        loading.start()
        try:
            xpub_base58 = Satochip_Connector.card_bip32_get_xpub(derivation_path, xtype, is_mainnet)
            master_xpub = Satochip_Connector.card_bip32_get_xpub("", xtype, is_mainnet)
        except Exception as e:
            loading.stop()
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=str(e),
            )
            return Destination(BackStackView)
        finally:
            loading.stop()

        fingerprint = HDKey.from_string(master_xpub).my_fingerprint
        fingerprint_hex = hexlify(fingerprint).decode("utf-8")
        if derivation_path.startswith("m/"):
            origin_path = derivation_path[2:]
        else:
            origin_path = derivation_path

        if self.script_type == SettingsConstants.NATIVE_SEGWIT:
            desc_str = f"wpkh([{fingerprint_hex}/{origin_path}]{xpub_base58}/{{0,1}}/*)"
        elif self.script_type == SettingsConstants.NESTED_SEGWIT:
            desc_str = f"sh(wpkh([{fingerprint_hex}/{origin_path}]{xpub_base58}/{{0,1}}/*))"
        elif self.script_type == SettingsConstants.LEGACY_P2PKH:
            desc_str = f"pkh([{fingerprint_hex}/{origin_path}]{xpub_base58}/{{0,1}}/*)"
        elif self.script_type == SettingsConstants.TAPROOT:
            desc_str = f"tr([{fingerprint_hex}/{origin_path}]{xpub_base58}/{{0,1}}/*)"
        else:
            desc_str = f"wpkh([{fingerprint_hex}/{origin_path}]{xpub_base58}/{{0,1}}/*)"

        descriptor = Descriptor.from_string(desc_str)

        selected_menu_num = self.run_screen(
            seed_screens.SeedExportXpubDetailsScreen,
            fingerprint=fingerprint_hex,
            derivation_path=derivation_path,
            xpub=xpub_base58,
            button_label=_("Confirm"),
        )

        if selected_menu_num != 0:
            return Destination(BackStackView)

        self.controller.multisig_wallet_descriptor = descriptor
        if self.controller.resume_main_flow == self.controller.FLOW__ADDRESS_EXPLORER:
            from seedsigner.views.seed_views import MultisigWalletDescriptorView
            return Destination(MultisigWalletDescriptorView, skip_current_view=True)
        elif self.controller.resume_main_flow == self.controller.FLOW__VERIFY_SINGLESIG_ADDR:
            from seedsigner.views.seed_views import SeedAddressVerificationView
            self.controller.resume_main_flow = None
            return Destination(SeedAddressVerificationView, skip_current_view=True)

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Success"),
            status_headline=None,
            text=_("Descriptor Loaded"),
            show_back_button=False,
        )

        # Deliberately Home, not BackStackView: this View is the tail of a
        # multi-View chain (script type -> account number -> here), so "back"
        # would land on the previous *chain* screen rather than on a menu. The
        # chain also has several entry points -- ToolsSatochipView and
        # ToolsKeycardView reach it with no resume_main_flow set -- so there is
        # no single entry menu to name here either.
        return Destination(MainMenuView)


# A Satodime keyslot records the *coin*, never the network: Javacryptotools'
# Constants.MAP_SLIP44_BY_SYMBOL has one entry per coin and no testnet variants, and the
# official apps carry testnet as a separate display flag. So SeedSigner writes the coin's
# slip44 and takes mainnet/testnet from SETTING__NETWORK exactly as the app takes it from
# its own settings. Per-coin address and key formats live in satodime_coins.
SATODIME_SLIP44_BTC = satodime_coins.SLIP44_BTC
SATODIME_SLIP44_BTC_BYTES = satodime_coins.slip44_bytes(satodime_coins.SLIP44_BTC)

# key_contract / key_tokenid are deprecated, but the applet still demands 34 bytes of
# each. The official app sends a block whose second byte is the 32-byte length
# (NFCCardService.seal), so a slot sealed here is byte-identical to one it sealed.
SATODIME_EMPTY_CONTRACT = [0x00, 0x20] + [0x00] * 32


def _satodime_pubkey(pub_comp):
    """Build an embit PublicKey from the compressed SEC bytes a Satodime returns.

    ``ec.PublicKey()`` takes secp256k1's *internal* 64-byte point, not a serialized
    key, so handing it the card's 33-byte SEC blob raises "Pubkey should be 64 bytes
    long". ``parse()`` is the constructor that reads SEC.
    """
    return ec.PublicKey.parse(bytes(pub_comp))


def _satodime_address(pub_comp, coin, is_testnet: bool) -> str:
    """A slot's deposit address, in the format the official Satodime apps derive.

    Each coin's rule comes straight from Javacryptotools: BTC and LTC are bech32
    P2WPKH (``BaseCoin.pubToAddress`` returns segwit whenever the coin supports it),
    BCH is CashAddr, XCP is legacy base58, and the EVM chains are keccak-derived.
    Getting this wrong prints a *different* address for the same key -- still
    spendable, but the official app would show a zero balance on anything sent to it.
    """
    return coin.address(_satodime_pubkey(pub_comp), is_testnet)


def _satodime_is_testnet(view) -> bool:
    """Whether to render addresses for testnet, mirroring the app's testnet toggle."""
    network = view.settings.get_value(SettingsConstants.SETTING__NETWORK)
    return network != SettingsConstants.MAINNET


def _satodime_slot_coin(slot_status):
    """The CoinSpec a keyslot holds, or None when the official app cannot show it."""
    return satodime_coins.coin_for_slip44(_satodime_slot_slip44(slot_status))


def _satodime_slot_slip44(slot_status) -> int:
    """The coin recorded on a keyslot, as an int.

    Slots sealed by SeedSigner before it wrote this metadata read back as 0; treat that
    as Bitcoin, which is the only coin this app seals.
    """
    raw = slot_status.get("key_slip44") or []
    if not raw:
        return SATODIME_SLIP44_BTC
    value = int.from_bytes(bytes(raw), "big")
    return SATODIME_SLIP44_BTC if value == 0 else value


# A Satodime keyslot holds no seed backup anywhere off the card. That is the feature,
# but it is also the one thing a user must grasp before sealing or re-sealing: if the
# card is lost or destroyed, the funds sitting on that slot's address are gone. Both
# the seal and re-seal guards below say this loudly.
SATODIME_NO_BACKUP_WARNING = (
    _mft("There is no backup for this card. If it's lost or destroyed, funds are unrecoverable.")
)

# The re-seal refusal needs both facts in one message; kept as its own constant so the
# combined text stays within the warning screen's 4-line budget.
SATODIME_RESEAL_REFUSAL_TEXT = (
    _mft("This slot is already sealed. No backup exists: if the card is lost or destroyed, funds are gone.")
)


def _satodime_unseal_warning(view, confirm_label: str) -> bool:
    """Loud heads-up before the irreversible ``SATODIME_UNSEAL_KEY`` step.

    Unsealing exposes the slot's private key, and the applet then refuses to seal that
    slot ever again (state goes to ``Unsealed``). Returns True when the user confirms,
    False when they backed out.
    """
    selected = view.run_screen(
        DireWarningScreen,
        title=_("Unseal Slot"),
        status_headline=None,
        text=_("Once unsealed, this slot\ncan never be re-sealed."),
        show_back_button=True,
        button_data=[ButtonOption(confirm_label)],
    )
    return selected != RET_CODE__BACK_BUTTON


def _satodime_require_rng_health(view) -> bool:
    """Fail closed unless the system RNG has passed its health monitor.

    Sealing mints a new key out of these bytes, so a degraded RNG must refuse to seal
    rather than ship a weaker key -- the same gate the password generator and the
    image-entropy seed flow apply before they produce a secret. Returns True when the
    RNG is healthy and sealing may continue.
    """
    if view.controller.hardware_rng_is_healthy:
        return True

    view.run_screen(
        WarningScreen,
        title=_("System RNG Error"),
        status_headline=None,
        text=view.controller.hardware_rng_failure_reason or _("System RNG health check failed."),
        show_back_button=False,
        button_data=[ButtonOption("I Understand")],
    )
    return False


# The applet's per-slot state machine (state_array byte). Every command accepts exactly
# one state and answers 0x9C52 otherwise: SEAL needs Uninitialized, UNSEAL needs Sealed,
# and GET_PRIVKEY / RESET need Unsealed. Prefer these over matching key_status_txt.
SATODIME_SLOT_UNINITIALIZED = "uninitialized"
SATODIME_SLOT_SEALED = "sealed"
SATODIME_SLOT_UNSEALED = "unsealed"
SATODIME_SLOT_UNKNOWN = "unknown"


def _format_benchmark_times(min_time: float, avg: float, max_time: float) -> str:
    return _("Min: {}s\nAvg: {}s\nMax: {}s").format(f"{min_time:.3f}", f"{avg:.3f}", f"{max_time:.3f}")


def _satodime_slot_state(slot_status) -> str:
    """The slot's applet state, from the numeric ``key_status`` byte.

    The byte and ``key_status_txt`` both come from pysatochip's DIC_STATE
    (0=Uninitialized, 1=Sealed, 2=Unsealed); reading the byte directly avoids any
    dependence on the exact text a pysatochip build emits.
    """
    state = slot_status.get("key_status")
    if state == 0:
        return SATODIME_SLOT_UNINITIALIZED
    if state == 1:
        return SATODIME_SLOT_SEALED
    if state == 2:
        return SATODIME_SLOT_UNSEALED
    return SATODIME_SLOT_UNKNOWN


def _satodime_state_label(state: str) -> str:
    if state == SATODIME_SLOT_UNINITIALIZED:
        return _("Uninitialized")
    if state == SATODIME_SLOT_SEALED:
        return _("Sealed")
    if state == SATODIME_SLOT_UNSEALED:
        return _("Unsealed")
    return _("Unknown")


def _satodime_slot_label(key_nbr, state, coin, address) -> str:
    """One line for the slot list: true state, coin, and the address when it has one."""
    label = _("Slot {} - {}").format(key_nbr, _satodime_state_label(state))
    if state in (SATODIME_SLOT_SEALED, SATODIME_SLOT_UNSEALED):
        if coin is None:
            return label + " - " + _("Unsupported")
        label += f" - {coin.symbol}"
        if address:
            label += f" - {address}"
    return label


def _satodime_read_slot(connector, key_nbr, is_testnet: bool):
    """Read one keyslot's status, state, coin and (for a live slot) deposit address.

    Returns ``(slot_status, state, coin, address)``. A read failure (e.g. the card
    answers get_pubkey with an empty body on an empty slot) yields ``None`` for the
    degraded fields so callers can fail gracefully instead of leaking an exception.
    """
    try:
        (_, _, _, slot_status) = connector.satodime_get_keyslot_status(key_nbr)
        state = _satodime_slot_state(slot_status)
        coin = None
        address = None
        if state != SATODIME_SLOT_UNINITIALIZED:
            coin = _satodime_slot_coin(slot_status)
            if coin is not None:
                (_, _, _, _, pub_comp) = connector.satodime_get_pubkey(key_nbr)
                address = _satodime_address(pub_comp, coin, is_testnet)
        return slot_status, state, coin, address
    except Exception:
        logger.exception("Satodime: slot %s read failed", key_nbr)
        return None, SATODIME_SLOT_UNKNOWN, None, None


def _satodime_build_cache(connector, is_testnet: bool) -> dict:
    """Snapshot every keyslot's state, coin and address once.

    The result is cached on the Controller so that navigating the slot list, per-slot
    action menus, and view-address screens never has to touch the card again. Only
    state-changing operations (seal/unseal/reset) invalidate the affected entry.
    """
    (_, _, _, status) = connector.satodime_get_status()
    max_keys = status.get("max_num_keys", 0)
    card_id = seedkeeper_utils.satodime_card_id(connector)
    slots = []
    for key_nbr in range(max_keys):
        _slot_status, state, coin, address = _satodime_read_slot(connector, key_nbr, is_testnet)
        slots.append((state, coin, address))
    return {"card_id": card_id, "max_keys": max_keys, "slots": slots}


def _satodime_cached_slot(controller, slot: int):
    """(state, coin, address) for ``slot`` from the Controller's cache, or None."""
    cache = controller.satodime_slot_cache
    if cache and 0 <= slot < len(cache["slots"]):
        return cache["slots"][slot]
    return None


def _satodime_write_slot_metadata(connector, slot, coin=None) -> bool:
    """Tag a freshly sealed slot with its coin, mirroring the official app's seal.

    The app seals and then immediately sends SET_KEYSLOT_STATUS with the coin's slip44
    (NFCCardService.seal). Without it the slot reads back as slip44 0x00000000, which
    the official apps show as an unknown asset with no balance lookup.
    """
    if coin is None:
        coin = satodime_coins.COINS[satodime_coins.SLIP44_BTC]
    try:
        (_r, sw1, sw2) = connector.satodime_set_keyslot_status_part0(
            slot,
            0x00,                       # RFU1
            0x00,                       # RFU2
            0x00,                       # key_asset: the app leaves this Undefined
            satodime_coins.slip44_bytes(coin.slip44),
            list(SATODIME_EMPTY_CONTRACT),
            list(SATODIME_EMPTY_CONTRACT),
        )
    except Exception:
        logger.exception("Satodime: failed to tag slot %s as %s", slot, coin.symbol)
        return False
    if sw1 != 0x90 or sw2 != 0x00:
        logger.warning(
            "Satodime: failed to tag slot %s as %s: %s",
            slot, coin.symbol, format_sw_error(sw1, sw2),
        )
        return False
    return True


def _satodime_is_claimed(connector) -> bool:
    """Whether INS_SETUP has run on this card.

    Until it has, the applet answers every state-changing APDU with 0x9C04 -- but
    status/keyslot/pubkey reads work fine, so read-only views need not care.
    """
    return bool(getattr(connector, "setup_done", False))


def _satodime_prepare(view, connector, needs_unlock: bool):
    """Get a Satodime ready for a view, or return where the user has to go first.

    ``needs_unlock`` marks the operations the applet gates behind the unlock code over
    a contactless reader: seal, unseal, reset, get-privkey and ownership transfer.
    Read-only views (status, keyslot, pubkey) pass False -- they work on an unclaimed
    card and over either medium, so they must not drag the user through a claim.

    The connection medium is never assumed: whatever secret is cached (or the zeroed
    placeholder) is applied and the operation proceeds. Over contact the applet skips
    the unlock check entirely; over NFC without a real key it rejects with 0x9C51,
    which the caller turns into a restore prompt (_satodime_handle_unlock_error).

    Returns a ``Destination`` to redirect to, or None to carry on.
    """
    if needs_unlock and not _satodime_is_claimed(connector):
        return Destination(ToolsSatodimeClaimView)

    seedkeeper_utils.apply_satodime_unlock_secret(view.controller, connector)
    if needs_unlock:
        # Sync the card's current unlock counter before any gated APDU. The applet
        # checks it on every state-changing operation over NFC and answers 0x9C50 for
        # a stale or zeroed value; satodime_get_status returns it without an unlock
        # code, and pysatochip caches it on the connector (each successful gated APDU
        # then advances both sides in lockstep). Never use the no-argument
        # satodime_set_unlock_counter() here -- it resets the counter to zeros.
        connector.satodime_get_status()
    else:
        connector.satodime_set_unlock_counter()

    return None


def _satodime_handle_unlock_error(view, sw1: int, sw2: int):
    """Turn an NFC unlock rejection into a restore prompt.

    The applet answers 0x9C50 (wrong counter) or 0x9C51 (wrong code) when it is on a
    contactless reader and the zeroed placeholder secret was sent instead of the real
    ownership key. Over contact these status words never occur, so this is a no-op
    there. Returns a ``Destination`` to redirect to when the error was an unlock
    failure (restore flow, or back out), else None for any other status word.
    """
    if sw1 != 0x9C or sw2 not in (0x50, 0x51):
        return None

    selected = view.run_screen(
        WarningScreen,
        title=_("Key Required"),
        status_headline=None,
        text=_("This card needs its\nownership key."),
        show_back_button=True,
        button_data=[ButtonOption("Restore Key")],
    )
    if selected == RET_CODE__BACK_BUTTON:
        return Destination(BackStackView)
    return Destination(ToolsSatodimeRestoreUnlockView)


def _satodime_prompt_nickname(view, initial: str = "") -> str | None:
    """Prompt for a human name for this key; returns stripped text or None.

    Backing out (or leaving it empty) means "no name" -- naming is optional and never
    cancels the surrounding workflow. Real screens return a dict; a mocked run_screen
    returns an int, which is treated as "cancelled".
    """
    ret = view.run_screen(ToolsTextQRTextEntryScreen, textToEncode=initial or "", title=_("Key Nickname"))
    if not isinstance(ret, dict) or "is_back_button" in ret:
        return None
    entered = (ret.get("textToEncode") or "").strip()
    return entered or None


def _satodime_cached_nickname(controller, card_id: str) -> str | None:
    """The name already on file for this card id in the session cache, or None.

    The reverse map is nickname -> (card_id, secret), so this scans for an entry whose
    card_id matches. Pre-fills the upfront naming prompt when re-showing a key that was
    already named earlier in the session.
    """
    if not card_id:
        return None
    for name, (cid, _secret) in (controller.Satodime_unlock_nicknames or {}).items():
        if cid == card_id:
            return name
    return None


class ToolsSatodimeClaimView(View):
    """Claim an unowned Satodime, then walk the user through backing up its ownership key.

    INS_SETUP is the only time the card ever emits its 20-byte unlock secret. On a
    contactless reader that secret is required for every later state change -- seal,
    unseal, reset, even handing the card on -- and it cannot be re-read, so losing it
    strands the card. Over a contact reader the applet ignores it entirely, so there is
    nothing worth backing up and this view claims and returns.

    A card that already has an owner is first released (ownership transfer) and then
    claimed: over a contact reader the applet skips the unlock check on the transfer;
    over NFC it needs the current owner's key, which we hold when we are that owner.
    """

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satodime"], require_pin=False)
        if not Satochip_Connector:
            return Destination(BackStackView)

        # Identify the card before anything state-changing. The id (UID_SHA1) is derived
        # from CPLC/IIN/CIN reads that some readers serve only intermittently -- a
        # connection can complete fine while the id comes back empty, and init_satochip
        # has already re-queried it. If it still cannot be identified the user can retry
        # or proceed anyway: naming the key in the backup step that follows keeps a
        # blank-id backup restorable (the name is matched against the card's own label).
        card_id = seedkeeper_utils.satodime_card_id(Satochip_Connector)
        if not card_id:
            # The id (CPLC/IIN/CIN) is missing on some readers; init_satochip already
            # re-queried it. Offer to retry the identification, or proceed and name the
            # key in the backup step that follows -- a named backup can still be matched
            # on restore even though its id reads blank.
            while True:
                selected = self.run_screen(
                    WarningScreen,
                    title=_("Cannot Identify Card"),
                    status_headline=None,
                    text=_("Can't identify card ID\n(Normal for some readers)"),
                    show_back_button=True,
                    button_data=[ButtonOption("Use Nickname Only"), ButtonOption("Retry")],
                )
                if selected == RET_CODE__BACK_BUTTON:
                    return Destination(BackStackView)
                if selected == 1:
                    # Retry: full reconnect + re-identify (init_satochip re-queries the id).
                    Satochip_Connector = seedkeeper_utils.init_satochip(
                        self, init_card_filter=["satodime"], require_pin=False
                    )
                    if not Satochip_Connector:
                        return Destination(BackStackView)
                    card_id = seedkeeper_utils.satodime_card_id(Satochip_Connector)
                    if card_id:
                        break  # identified on retry -> proceed to the claim
                    continue   # still blank -> show the warning again
                # Use Nickname Only (selected == 0): proceed with a blank id; the backup
                # step that follows is where the key gets named.
                break

        if _satodime_is_claimed(Satochip_Connector):
            # Taking ownership erases the current owner's key (their sealed slots and
            # funds survive -- only the NFC gate changes), so confirm before doing it.
            selected = self.run_screen(
                DireWarningScreen,
                title=_("Already Claimed"),
                status_headline=None,
                text=_("This card has an owner.\nTaking ownership erases their key."),
                show_back_button=True,
                button_data=[ButtonOption("Take Ownership")],
            )
            if selected != 0:
                return Destination(BackStackView)

            redirect = _satodime_prepare(self, Satochip_Connector, needs_unlock=True)
            if redirect:
                return redirect

            self.loading_screen = LoadingScreenThread(text=_("Transferring Ownership"))
            self.loading_screen.start()
            try:
                (_response, sw1, sw2) = Satochip_Connector.satodime_initiate_ownership_transfer()
            except Exception as e:
                logger.exception("Satodime ownership transfer failed")
                sw1 = sw2 = None
                transfer_error = str(e)[:100]
            else:
                transfer_error = None if (sw1 == 0x90 and sw2 == 0x00) else format_sw_error(sw1, sw2)
            finally:
                self.loading_screen.stop()

            if transfer_error is not None:
                # Over NFC without the current owner's key the applet answers 0x9C50/0x9C51;
                # offer to restore that key rather than showing a raw status word. Backing
                # out of this view and re-entering it retries with the restored key cached.
                redirect = _satodime_handle_unlock_error(self, sw1 or 0, sw2 or 0)
                if redirect:
                    return redirect
                self.run_screen(
                    WarningScreen,
                    title=_("Transfer Failed"),
                    status_headline=None,
                    text=transfer_error,
                    show_back_button=True,
                )
                return Destination(BackStackView)

            # The card is now unclaimed (setupDone=False); the claim below mints a fresh
            # counter+secret that supersedes the old owner's key. Skip the "Card Unclaimed"
            # confirm -- the user already confirmed taking ownership above.
            Satochip_Connector.setup_done = False
        else:
            # Claiming mints a fresh secret, so doing it to a card that is mid-transfer
            # takes the card away from whoever it was being handed to.
            selected = self.run_screen(
                WarningScreen,
                title=_("Card Unclaimed"),
                status_headline=None,
                text=_("This Satodime has no owner.\nClaim it for this device?"),
                show_back_button=False,
                button_data=[ButtonOption("Claim Card"), ButtonOption("Cancel")],
            )
            if selected != 0:
                return Destination(BackStackView)

        self.loading_screen = LoadingScreenThread(text=_("Claiming Card"))
        self.loading_screen.start()
        try:
            (_response, sw1, sw2) = seedkeeper_utils.claim_satodime_ownership(Satochip_Connector)
        except Exception as e:
            logger.exception("Satodime claim failed")
            claim_error = str(e)[:100]
        else:
            claim_error = None if (sw1 == 0x90 and sw2 == 0x00) else format_sw_error(sw1, sw2)
        finally:
            self.loading_screen.stop()

        if claim_error is not None:
            self.run_screen(
                WarningScreen,
                title=_("Claim Failed"),
                status_headline=None,
                text=claim_error,
                show_back_button=True,
            )
            return Destination(BackStackView)

        # card_setup() caches the freshly minted counter + secret on this connector. The
        # id was derived (and retried) before the claim above, so it is valid here:
        # CPLC/IIN/CIN are OS-level data that claiming does not change.
        seedkeeper_utils.cache_satodime_unlock_secret(
            self.controller, card_id, list(Satochip_Connector.unlock_secret)
        )

        # Always offer the backup: over NFC this key is required for every later state
        # change and cannot be re-read; over contact it buys nothing but the user can
        # skip. The medium cannot be detected reliably (dual-interface readers), so we
        # err on the side of offering rather than silently skipping.
        # ClaimView is a transient redirect; skip_current_view omits it from history so
        # BackStackView from the backup flow pops straight back to the view that needed
        # the claim (the slot-action view / card settings) instead of re-running this view.
        return Destination(
            ToolsSatodimeBackupUnlockView,
            view_args=dict(card_id=card_id, from_claim=True),
            skip_current_view=True,
        )


class ToolsSatodimeBackupUnlockView(View):
    """Back up the ownership key: choose how to save it, then prove you captured it.

    Opens with a chooser -- photograph the QR (the read-back is the point: a QR the user
    never scanned is a backup they cannot be sure they have) or write a copy straight to
    the MicroSD. The two are complements, not substitutes: the exit button only turns
    into a positive completion once a matching backup sits on the MicroSD or the read-back
    has verified one.

    Reached two ways: right after a claim (``from_claim=True``, where finishing the
    backup finalises the claim) and from Card Settings re-showing a cached key. When a
    matching backup already exists, the exit button says so instead of warning about
    skipping an unverified backup.
    """

    def __init__(self, card_id: str = None, from_claim: bool = False, nickname: str | None = None):
        super().__init__()
        self.card_id = card_id
        self.from_claim = from_claim
        # A name carried in from the claim step (only set when the card's id read blank
        # and the user chose "Use Nickname Only"); pre-fills the upfront prompt below.
        self.nickname = nickname

    def run(self):
        from seedsigner.gui.screens.screen import QRDisplayScreen
        from seedsigner.models.encode_qr import GenericStaticQrEncoder

        card_id = self.card_id
        secret = (
            seedkeeper_utils.get_cached_satodime_unlock_secret(self.controller, card_id)
            if card_id
            else None
        )
        if not secret:
            self.run_screen(
                WarningScreen,
                title=_("No Ownership Key"),
                status_headline=None,
                text=_("Claim the card first."),
                show_back_button=True,
            )
            return Destination(BackStackView)

        # Name the key up front: it is carried in the backup payload, written to the
        # card's own label, and recorded in the session cache -- together these let a
        # later restore identify this key even when its UID reads blank. Pre-filled with
        # any name already on file (carried from the claim step or read from the card).
        initial_name = self.nickname or _satodime_cached_nickname(self.controller, card_id)
        nickname = _satodime_prompt_nickname(self, initial=initial_name or "")
        if nickname:
            seedkeeper_utils.cache_satodime_unlock_secret(
                self.controller, card_id, secret, nickname
            )
            self._write_card_label(nickname)
        payload = seedkeeper_utils.format_satodime_unlock_payload(card_id, secret, nickname)

        self.run_screen(
            DireWarningScreen,
            title=_("Ownership Key"),
            status_headline=None,
            text=_("Back this up now. It can\nnever be shown again."),
            show_back_button=False,
            button_data=[ButtonOption("Continue")],
        )

        # The security property users most often get wrong about Satodime: this code is
        # proximity protection, not theft protection.
        self.run_screen(
            WarningScreen,
            title=_("Not Theft Proof"),
            status_headline=None,
            text=_("A contact reader can unseal\nthis card without this key."),
            show_back_button=False,
            button_data=[ButtonOption("I Understand")],
        )

        # The consequence of skipping the backup, shown up front as well: users who bail
        # out before reading it at skip time have already lost the key.
        self.run_screen(
            DireWarningScreen,
            title=_("If You Lose It"),
            status_headline=None,
            text=_("Without this key, a contact reader is needed to reclaim ownership. NFC-only cards are locked."),
            show_back_button=False,
            button_data=[ButtonOption("I Understand")],
        )

        while True:
            # A matching backup on the MicroSD means there is nothing left to verify, so
            # exiting becomes a positive completion rather than a scary skip. Re-checked
            # every pass so saving one mid-flow flips the button without re-entering this
            # view (save -> back here -> "Finalise Claim").
            if self._microsd_backup_matches(card_id, secret):
                exit_label = _("Finalise Claim") if self.from_claim else _("Done")
            else:
                exit_label = _("Skip Verification")

            selected = self.run_screen(
                ButtonListScreen,
                title=_("Back Up Ownership Key"),
                is_button_text_centered=False,
                button_data=[
                    ButtonOption("Show QR Code"),
                    ButtonOption("Save to MicroSD"),
                    ButtonOption(exit_label),
                ],
                show_back_button=False,
            )

            if selected == 1:
                self._save_to_microsd(card_id, payload)
                continue

            if selected == 2:
                if exit_label != "Skip Verification":
                    # A verified copy already exists on the MicroSD; nothing to warn about.
                    return Destination(BackStackView)
                confirm = self.run_screen(
                    DireWarningScreen,
                    title=_("Skip Backup?"),
                    status_headline=None,
                    text=_("Without this key, a contact reader is needed to reclaim ownership. NFC-only cards are locked."),
                    show_back_button=True,
                    button_data=[ButtonOption("Skip Anyway")],
                )
                if confirm == RET_CODE__BACK_BUTTON:
                    continue
                return Destination(BackStackView)

            # Show QR Code: photograph it, then prove the capture by scanning it back.
            while True:
                self.run_screen(QRDisplayScreen, qr_encoder=GenericStaticQrEncoder(data=payload))

                scan_selected = self.run_screen(
                    ButtonListScreen,
                    title=_("Verify Backup"),
                    is_button_text_centered=False,
                    button_data=[ButtonOption("Scan It Back"), ButtonOption("Show QR Again")],
                    show_back_button=True,  # back returns to the save-method chooser
                )

                if scan_selected == RET_CODE__BACK_BUTTON:
                    break

                if self._scan_matches(payload):
                    self.run_screen(
                        LargeIconStatusScreen,
                        title=_("Backup Verified"),
                        status_headline=None,
                        text=_("Keep it safe and private."),
                        show_back_button=False,
                    )
                    return Destination(BackStackView)

                self.run_screen(
                    WarningScreen,
                    title=_("No Match"),
                    status_headline=None,
                    text=_("That is not this card's\nownership key."),
                    show_back_button=False,
                    button_data=[ButtonOption("Try Again")],
                )

    def _scan_matches(self, payload: str) -> bool:
        scanned = _satodime_scan_text(self)
        return scanned is not None and scanned.strip() == payload

    def _write_card_label(self, nickname: str):
        """Best-effort: persist the key's nickname on the card itself as its label.

        The Satodime applet only accepts a label write once claimed (0x9C04 before
        that), and some readers or applets may not support it at all -- either way this
        is optional metadata, so every failure is swallowed silently. A matching label
        later lets a restore identify the card when its UID reads blank.
        """
        connector = getattr(self.controller, "Satochip_Connector", None)
        if connector is None:
            return
        try:
            (_r, _sw1, _sw2) = connector.card_set_label(nickname[:64])
        except Exception:
            pass

    def _microsd_backup_matches(self, card_id: str, secret) -> bool:
        """Whether this card's backup file on the MicroSD already holds this exact key.

        Silent by design -- it drives a button label, so no screens here. Any failure to
        read or parse (no card, no file, junk content, even a non-path test stand-in)
        simply means "no matching backup".
        """
        import os
        from seedsigner.hardware.microsd import MicroSD

        if not MicroSD.get_instance().is_inserted:
            return False
        try:
            filepath = os.path.join(
                MicroSD.get_microsd_dir(),
                seedkeeper_utils.satodime_unlock_backup_filename(card_id),
            )
            with open(filepath, "r", encoding="utf-8") as f:
                parsed = seedkeeper_utils.parse_satodime_unlock_payload(f.read())
        except (OSError, TypeError, ValueError):
            return False
        # The nickname is display metadata only -- the key itself must match.
        return parsed[0] == card_id and parsed[1] == list(secret)

    def _save_to_microsd(self, card_id: str, payload: str):
        import os
        from seedsigner.hardware.microsd import MicroSD

        if not MicroSD.get_instance().is_inserted:
            self.run_screen(
                WarningScreen,
                title=_("MicroSD"),
                status_headline=_("No card detected"),
                text=_("Insert a microSD card\nand try again."),
                show_back_button=False,
                button_data=[ButtonOption("OK")],
            )
            return

        filename = seedkeeper_utils.satodime_unlock_backup_filename(card_id)
        filepath = os.path.join(MicroSD.get_microsd_dir(), filename)
        try:
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(payload)
        except OSError as e:
            self.run_screen(
                WarningScreen,
                title=_("MicroSD"),
                status_headline=_("Save failed"),
                text=str(e)[:100],
                show_back_button=False,
                button_data=[ButtonOption("OK")],
            )
            return

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Saved"),
            status_headline=None,
            text=_("Anyone with this microSD\ncan read the code."),
            show_back_button=False,
            button_data=[ButtonOption("OK")],
        )


class ToolsSatodimeRestoreUnlockView(View):
    """Load a previously backed-up ownership key back into this session."""

    LOAD_MICROSD = ButtonOption("Load Ownership Key from MicroSD")
    SCAN = ButtonOption("Scan Ownership Key")

    def run(self):
        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satodime"], require_pin=False)
        if not Satochip_Connector:
            return Destination(BackStackView)

        # The connection completed but the card may still have no usable id (CPLC/IIN/CIN
        # come back blank on some readers); init_satochip has already re-queried it. A
        # blank id is not a dead end: the key's nickname can still identify the card via
        # its own label, and the user may load anyway.
        card_id = seedkeeper_utils.satodime_card_id(Satochip_Connector)
        card_label = self._read_card_label(Satochip_Connector)

        # A backup for this card on the MicroSD is the fastest restore path, so offer it
        # first when one exists; with nothing on the card there is no menu -- scanning is
        # the only option and starts immediately. The filename is keyed by the id, so a
        # blank id can never be looked up: scan is the only path then.
        if card_id and self._microsd_has_backup(card_id):
            selected = self.run_screen(
                ButtonListScreen,
                title=_("Ownership Key"),
                is_button_text_centered=False,
                button_data=[self.LOAD_MICROSD, self.SCAN],
                show_back_button=True,
            )
            if selected == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)
            use_microsd = (selected == 0)
        else:
            use_microsd = False

        payload = self._read_microsd(card_id) if use_microsd else _satodime_scan_text(self)

        if payload is None:
            return Destination(BackStackView)

        parsed = seedkeeper_utils.parse_satodime_unlock_payload(payload)
        if parsed is None:
            self.run_screen(
                WarningScreen,
                title=_("Not a Backup"),
                status_headline=None,
                text=_("That is not a Satodime\nownership key."),
                show_back_button=True,
            )
            return Destination(BackStackView)

        backup_card_id, secret, nickname = parsed

        # Match the presented card against the backup. The UID is the primary channel;
        # when either side's id is blank, a matching nickname (backup field vs the
        # label written on the card at backup time) identifies it just as well and the
        # key loads without further confirmation. Anything else -- no nickname, or one
        # that does not match while the UIDs also disagree -- warns and offers a
        # force-load: a wrong key is self-correcting, it simply fails at the applet's
        # gate with "Key Required" until re-restored from the right code.
        uid_match = bool(card_id) and backup_card_id == card_id
        nickname_match = bool(nickname) and nickname == (card_label or "")
        if not (uid_match or ((not card_id or not backup_card_id) and nickname_match)):
            # A blank card id is a different situation from a genuine mismatch: the
            # key simply cannot be matched automatically, so say that instead of
            # accusing the user of scanning the wrong backup.
            if not card_id:
                title = _("Blank Card ID")
                text = _("This key can't be matched\nto the card automatically.")
            elif nickname:
                title = _("Wrong Card")
                text = _("Key named '{}' belongs\nto a different Satodime.").format(nickname[:16])
            else:
                title = _("Wrong Card")
                text = _("That code belongs to a\ndifferent Satodime.")
            selected = self.run_screen(
                DireWarningScreen,
                title=title,
                status_headline=None,
                text=text,
                show_back_button=True,
                button_data=[ButtonOption("Load Anyway")],
            )
            if selected != 0:
                return Destination(BackStackView)

        # Cache under the presented card's id -- "" for a blank one, which is exactly
        # what apply_satodime_unlock_secret looks up while this unidentified card stays
        # in session.
        seedkeeper_utils.cache_satodime_unlock_secret(self.controller, card_id, secret)
        self.run_screen(
            LargeIconStatusScreen,
            title=_("Ownership Key Set"),
            status_headline=None,
            text=_("Loaded for this session."),
            show_back_button=False,
        )
        return Destination(BackStackView)

    def _read_card_label(self, connector):
        """The nickname persisted on the card itself at backup time, or None.

        pysatochip answers '(none)' for unsupported and '(unknown)' for failed label
        reads; both mean "no usable label". Best effort -- a missing label simply
        means the nickname channel cannot confirm the card.
        """
        try:
            (_r, _sw1, _sw2, label) = connector.card_get_label()
        except Exception:
            return None
        if not isinstance(label, str):
            return None
        label = label.strip()
        if not label or label in ("(none)", "(unknown)"):
            return None
        return label

    def _microsd_has_backup(self, card_id: str) -> bool:
        """Whether this card's backup file exists on the MicroSD and parses as its key.

        Silent by design -- it decides which restore path to offer first, so no screens
        here. A missing, unreadable, or other-card file means "no backup here". (It cannot
        tell whether the key is still current: only using it reveals that.)
        """
        import os
        from seedsigner.hardware.microsd import MicroSD

        if not MicroSD.get_instance().is_inserted:
            return False
        try:
            filepath = os.path.join(
                MicroSD.get_microsd_dir(),
                seedkeeper_utils.satodime_unlock_backup_filename(card_id),
            )
            with open(filepath, "r", encoding="utf-8") as f:
                parsed = seedkeeper_utils.parse_satodime_unlock_payload(f.read())
        except (OSError, TypeError, ValueError):
            return False
        return parsed is not None and parsed[0] == card_id

    def _read_microsd(self, card_id: str):
        import os
        from seedsigner.hardware.microsd import MicroSD

        if not MicroSD.get_instance().is_inserted:
            self.run_screen(
                WarningScreen,
                title=_("MicroSD"),
                status_headline=_("No card detected"),
                text=_("Insert a microSD card\nand try again."),
                show_back_button=True,
            )
            return None

        filepath = os.path.join(
            MicroSD.get_microsd_dir(),
            seedkeeper_utils.satodime_unlock_backup_filename(card_id),
        )
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                return f.read()
        except OSError:
            self.run_screen(
                WarningScreen,
                title=_("Not Found"),
                status_headline=None,
                text=_("No backup on this microSD\nfor this Satodime."),
                show_back_button=True,
            )
            return None


def _satodime_scan_text(view):
    """Scan one plain-text QR, returning its contents or None."""
    from seedsigner.gui.screens.scan_screens import ScanScreen
    from seedsigner.models.decode_qr import DecodeQR

    # is_text=True: without it, DecodeQR runs detect_segment_type() on the payload and
    # classifies this card's backup string as INVALID (it matches no known format), so
    # the scan-back could never verify. Same pattern as the GPG text-QR scans.
    decoder = DecodeQR(is_text=True)
    ScanScreen(decoder=decoder, instructions_text="Scan the backup QR").display()
    view.controller.reset_screensaver_timeout()
    if not decoder.is_complete:
        return None
    return decoder.get_text()


class ToolsSatodimeView(View):
    """Main Satodime menu: Key Slots, Claim Ownership, Transfer Ownership, Card Settings."""
    KEY_SLOTS = ButtonOption("Key Slots")
    CLAIM_OWNERSHIP = ButtonOption("Claim Ownership")
    TRANSFER = ButtonOption("Transfer Ownership")
    CARD_SETTINGS = ButtonOption("Card Settings")

    def run(self):
        button_data = [self.KEY_SLOTS, self.CLAIM_OWNERSHIP, self.TRANSFER, self.CARD_SETTINGS]

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title="Satodime",
            is_button_text_centered=False,
            button_data=button_data,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        if button_data[selected_menu_num] == self.KEY_SLOTS:
            return Destination(ToolsSatodimeSlotsView)
        elif button_data[selected_menu_num] == self.CLAIM_OWNERSHIP:
            return Destination(ToolsSatodimeClaimView)
        elif button_data[selected_menu_num] == self.TRANSFER:
            return Destination(ToolsSatodimeTransferOwnershipView)
        elif button_data[selected_menu_num] == self.CARD_SETTINGS:
            return Destination(ToolsSatodimeCardSettingsView)


class ToolsSatodimeSlotsView(View):
    """The slot list. Reads every keyslot from the card once and caches the result so
    that subsequent navigation (per-slot menus, View Address) never has to touch the
    card again until a state-changing operation invalidates the cache for that slot.
    """

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        # Use the cache if it's still valid for this session.
        if self.controller.satodime_slot_cache:
            return self._show_list(self.controller.satodime_slot_cache)

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satodime"], require_pin=False)
        if not Satochip_Connector:
            return Destination(BackStackView)

        redirect = _satodime_prepare(self, Satochip_Connector, needs_unlock=False)
        if redirect:
            return redirect

        self.loading_screen = LoadingScreenThread(text=_("Fetching Slots") + "\n\n\n\n\n\n")
        self.loading_screen.start()
        try:
            is_testnet = _satodime_is_testnet(self)
            self.controller.satodime_slot_cache = _satodime_build_cache(Satochip_Connector, is_testnet)
        finally:
            self.loading_screen.stop()

        if not self.controller.satodime_slot_cache["slots"]:
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=_("No slots found"),
                show_back_button=True,
            )
            return Destination(BackStackView)

        return self._show_list(self.controller.satodime_slot_cache)

    def _show_list(self, cache):
        slots_data = cache["slots"]
        button_data = [
            ButtonOption(_satodime_slot_label(key_nbr, state, coin, address))
            for key_nbr, (state, coin, address) in enumerate(slots_data)
        ]

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title="Satodime",
            is_button_text_centered=False,
            button_data=button_data,
            show_back_button=True,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        return Destination(ToolsSatodimeSlotMenuView, view_args=dict(slot=selected_menu_num))


class ToolsSatodimeSlotMenuView(View):
    """Actions for one keyslot, filtered by its current applet state.

    Reads the slot's state from the Controller cache (built by ToolsSatodimeSlotsView)
    so it never touches the card on its own. State-changing action views (seal, unseal,
    reset) update the cache entry so returning here after an action reflects the new
    state immediately.
    """
    SEAL = ButtonOption("Seal Slot (Initialise New Key)")
    VIEW_ADDRESS = ButtonOption("View Address (QR)")
    UNSEAL = ButtonOption("Unseal Slot (Access Private Key)")
    VIEW_PRIVKEY = ButtonOption("View Private Key (QR)")
    SIGN_TX = ButtonOption("Sign Transaction")
    LOAD_KEY = ButtonOption("Load Key to SeedSigner")
    RESET = ButtonOption("Reset Slot")

    def __init__(self, slot: int = 0):
        super().__init__()
        self.slot = slot

    def run(self):
        cached = _satodime_cached_slot(self.controller, self.slot)
        if cached is None:
            # Cache not built yet (e.g. reached via a stale back stack). Rebuild.
            return Destination(ToolsSatodimeSlotsView)

        state, coin, _address = cached

        if state == SATODIME_SLOT_UNKNOWN:
            self.run_screen(
                WarningScreen,
                title=_("Slot {}").format(self.slot),
                status_headline=_("Unknown State"),
                text=_("This slot is in\nan unknown state."),
                show_back_button=True,
            )
            return Destination(BackStackView)

        coin_is_btc = coin is not None and coin.slip44 == satodime_coins.SLIP44_BTC

        actions = []
        if state == SATODIME_SLOT_UNINITIALIZED:
            actions = [self.SEAL]
        elif state == SATODIME_SLOT_SEALED:
            if coin is not None:
                actions.append(self.VIEW_ADDRESS)
            actions.append(self.UNSEAL)
            if coin_is_btc:
                actions.append(self.SIGN_TX)
        else:  # SATODIME_SLOT_UNSEALED
            # get_pubkey works on unsealed slots too, so the deposit address is
            # still viewable (the key is exposed, but the address is public data).
            if coin is not None:
                actions.append(self.VIEW_ADDRESS)
                actions.append(self.VIEW_PRIVKEY)
            if coin_is_btc:
                actions.append(self.SIGN_TX)
                actions.append(self.LOAD_KEY)
            actions.append(self.RESET)

        selected = self.run_screen(
            ButtonListScreen,
            title=_("Slot {}").format(self.slot),
            is_button_text_centered=False,
            button_data=actions,
            show_back_button=True,
        )

        if selected == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        choice = actions[selected]
        args = dict(slot=self.slot)
        if choice == self.SEAL:
            return Destination(ToolsSatodimeSealSlotView, view_args=args)
        if choice == self.VIEW_ADDRESS:
            return Destination(ToolsSatodimeViewAddressView, view_args=args)
        if choice == self.UNSEAL:
            return Destination(ToolsSatodimeUnsealSlotView, view_args=args)
        if choice == self.VIEW_PRIVKEY:
            return Destination(ToolsSatodimeViewPrivateKeyView, view_args=args)
        if choice == self.SIGN_TX:
            return Destination(ToolsSatodimeSignTxView, view_args=args)
        if choice == self.LOAD_KEY:
            return Destination(ToolsSatodimeLoadKeyView, view_args=args)
        if choice == self.RESET:
            return Destination(ToolsSatodimeResetSlotView, view_args=args)


class ToolsSatodimeCardSettingsView(View):
    """Card-management functions scoped to a Satodime card.

    Only the subset of the former 'Common Functions' that Satodime supports is
    offered here: Card Info and Genuine Check (Change PIN/Label/NFC, Factory Reset
    and NDEF are not implemented by the Satodime applet -- NDEF only exists in the
    unreleased v0.2-beta applet build, so offering it would just fail on every card).
    """
    INFO = ButtonOption("Card Info")
    GENUINE = ButtonOption("Genuine Check")
    BACKUP_UNLOCK = ButtonOption("Back Up Ownership Key")
    RESTORE_UNLOCK = ButtonOption("Restore Ownership Key")

    _CARD_FILTER = ["satodime"]

    def run(self):
        button_data = [
            self.INFO,
            self.GENUINE,
            self.BACKUP_UNLOCK,
            self.RESTORE_UNLOCK,
        ]

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Satodime Settings"),
            is_button_text_centered=False,
            button_data=button_data,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.INFO:
            return Destination(ToolsSmartcardInfoView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.GENUINE:
            return Destination(ToolsSmartcardGenuineCheckView, view_args=dict(card_filter=self._CARD_FILTER))

        elif button_data[selected_menu_num] == self.BACKUP_UNLOCK:
            # Re-showing the code only works while it is still cached from this
            # session's claim; the card cannot be asked for it a second time.
            return Destination(ToolsSatodimeReshowUnlockView)

        elif button_data[selected_menu_num] == self.RESTORE_UNLOCK:
            return Destination(ToolsSatodimeRestoreUnlockView)


class ToolsSatodimeReshowUnlockView(View):
    """Re-open the backup flow for a card claimed earlier in this session."""

    def run(self):
        Satochip_Connector = seedkeeper_utils.init_satochip(
            self, init_card_filter=["satodime"], require_pin=False
        )
        if not Satochip_Connector:
            return Destination(BackStackView)

        card_id = seedkeeper_utils.satodime_card_id(Satochip_Connector)
        if not card_id:
            # init_satochip already re-queried the id. Without it a cache lookup by id
            # would miss -- but a key named earlier this session can still be found by
            # name, so offer that instead of dead-ending.
            while True:
                selected = self.run_screen(
                    WarningScreen,
                    title=_("Cannot Identify Card"),
                    status_headline=None,
                    text=_("Can't identify card ID\n(Normal for some readers)"),
                    show_back_button=True,
                    button_data=[ButtonOption("Use Nickname Only"), ButtonOption("Retry")],
                )
                if selected == RET_CODE__BACK_BUTTON:
                    return Destination(BackStackView)
                if selected == 1:
                    # Retry: full reconnect + re-identify (init_satochip re-queries the id).
                    Satochip_Connector = seedkeeper_utils.init_satochip(
                        self, init_card_filter=["satodime"], require_pin=False
                    )
                    if not Satochip_Connector:
                        return Destination(BackStackView)
                    card_id = seedkeeper_utils.satodime_card_id(Satochip_Connector)
                    if card_id:
                        break  # identified on retry -> fall through to the id lookup
                    continue   # still blank -> show the warning again
                # Use Nickname Only: find the key by its name and export that.
                nickname = _satodime_prompt_nickname(self)
                if not nickname:
                    continue  # cancelled -> back to the warning screen
                found = seedkeeper_utils.find_cached_satodime_unlock_by_nickname(
                    self.controller, nickname
                )
                if not found:
                    self.run_screen(
                        WarningScreen,
                        title=_("No Matching Key"),
                        status_headline=None,
                        text=_("No key named '{}'\nis cached this session.").format(nickname[:16]),
                        show_back_button=True,
                    )
                    continue
                card_id, _secret = found
                break

        cached_secret = seedkeeper_utils.get_cached_satodime_unlock_secret(self.controller, card_id)
        if not cached_secret:
            self.run_screen(
                WarningScreen,
                title=_("No Ownership Key"),
                status_headline=None,
                text=_("The card only reveals it\nwhen first claimed."),
                show_back_button=True,
            )
            return Destination(BackStackView)

        # Transient dispatcher: omit this view from history so the backup flow's
        # BackStackView lands back on Card Settings, not on this forwarding view
        # (which would re-show the unlock-code menu in a loop).
        return Destination(ToolsSatodimeBackupUnlockView, view_args=dict(card_id=card_id), skip_current_view=True)


class ToolsSatodimeSealSlotView(View):
    """Seal an (uninitialized) keyslot: pick a coin, then mint the key on-card."""

    def __init__(self, slot: int = 0):
        super().__init__()
        self.slot = slot

    def _done(self):
        return Destination(ToolsSatodimeSlotMenuView, view_args=dict(slot=self.slot))

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satodime"], require_pin=False)
        if not Satochip_Connector:
            return Destination(BackStackView)

        redirect = _satodime_prepare(self, Satochip_Connector, needs_unlock=True)
        if redirect:
            return redirect

        is_testnet = _satodime_is_testnet(self)
        cached = _satodime_cached_slot(self.controller, self.slot)
        state = cached[0] if cached else SATODIME_SLOT_UNKNOWN

        if state != SATODIME_SLOT_UNINITIALIZED:
            # Re-seal of a previously used slot. The applet refuses it (0x9C52) and
            # the user needs to understand why: no backup, and re-sealing orphans any
            # funds on the old address.
            self.run_screen(
                DireWarningScreen,
                title=_("Cannot Re-Seal"),
                status_headline=None,
                text=SATODIME_RESEAL_REFUSAL_TEXT,
                show_back_button=True,
                button_data=[ButtonOption("OK")],
            )
            return self._done()

        # Sealing mints a new key from system-RNG entropy; refuse (fail closed) if the
        # background health monitor has flagged the source, mirroring the password
        # generator and image-entropy seed flows.
        if not _satodime_require_rng_health(self):
            return self._done()

        # Which chain this vault is for. The card records only the coin, and the
        # official apps read that back to pick an address format and a balance
        # explorer -- so an untagged slot shows up there as an unknown asset.
        coin_choice = self.run_screen(
            ButtonListScreen,
            title=_("Seal As"),
            is_button_text_centered=False,
            button_data=[
                ButtonOptionWithoutTranslation(f"{c.symbol} - {c.display_name}")
                for c in satodime_coins.SEALABLE_COINS
            ],
            show_back_button=True,
        )
        if coin_choice == RET_CODE__BACK_BUTTON:
            return self._done()
        coin = satodime_coins.SEALABLE_COINS[coin_choice]

        # Loud, no skips: a Satodime backs its keys on nothing but the card. If the
        # card is lost or destroyed, the funds on this fresh address are gone.
        selected = self.run_screen(
            DireWarningScreen,
            title=_("No Backup"),
            status_headline=None,
            text=SATODIME_NO_BACKUP_WARNING,
            show_back_button=True,
            button_data=[ButtonOption("Seal Slot")],
        )
        if selected == RET_CODE__BACK_BUTTON:
            return self._done()

        # Card-side sealing entropy; never logged or persisted (AGENTS security).
        #
        # Re-check the RNG monitor here as well as at flow entry: it runs continuously
        # and can turn unhealthy while the user was stepping through the pickers, and
        # this is the moment its bytes actually get folded into the key. The per-draw
        # quality check then catches a single low-entropy draw the background monitor
        # (one sample/minute) could miss.
        if not _satodime_require_rng_health(self):
            return self._done()

        from seedsigner.views.tools_views import _ensure_entropy_quality
        entropy = os.urandom(32)
        try:
            _ensure_entropy_quality(
                entropy,
                _("System RNG entropy too low.\nTry again later."),
                min_entropy=4.0,
            )
        except ValueError as e:
            self.run_screen(
                WarningScreen,
                title=_("System RNG Error"),
                status_headline=None,
                text=str(e),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return self._done()

        self.loading_screen = LoadingScreenThread(text=_("Sealing Slot") + "\n\n\n\n\n\n")
        self.loading_screen.start()
        (_unused, sw1, sw2, _unused, pub_comp) = Satochip_Connector.satodime_seal_key(self.slot, entropy)
        self.loading_screen.stop()

        if sw1 != 0x90 or sw2 != 0x00:
            redirect = _satodime_handle_unlock_error(self, sw1, sw2)
            if redirect:
                return redirect
            # 0x9C52 means the slot was somehow not Uninitialized -- e.g. the state
            # changed under us. That is the re-seal case again.
            if sw1 == 0x9C and sw2 == 0x52:
                self.run_screen(
                    DireWarningScreen,
                    title=_("Cannot Re-Seal"),
                    status_headline=None,
                    text=SATODIME_RESEAL_REFUSAL_TEXT,
                    show_back_button=True,
                    button_data=[ButtonOption("OK")],
                )
            else:
                self.run_screen(
                    WarningScreen,
                    title=_("Seal Failed"),
                    status_headline=None,
                    text=format_sw_error(sw1, sw2),
                    show_back_button=True,
                )
            return self._done()

        # Tag the slot with its coin so the official Satodime apps recognise it.
        # Advisory only: the key is already sealed and its address is valid either
        # way, so a failure here is logged rather than shown as a failed seal.
        _satodime_write_slot_metadata(Satochip_Connector, self.slot, coin)

        address = _satodime_address(pub_comp, coin, is_testnet)

        # Update the cache so the slot menu immediately reflects the new state.
        if self.controller.satodime_slot_cache:
            self.controller.satodime_slot_cache["slots"][self.slot] = (
                SATODIME_SLOT_SEALED, coin, address,
            )

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Success"),
            status_headline=None,
            text=_("Slot {} sealed {}\n{}").format(self.slot, coin.symbol, address),
            show_back_button=False,
        )

        return self._done()


class ToolsSatodimeUnsealSlotView(View):
    """Unseal a sealed keyslot: exposes the key permanently (cannot be re-sealed).

    Only flips the state; the key itself is shown via "View Private Key".
    """

    def __init__(self, slot: int = 0):
        super().__init__()
        self.slot = slot

    def _done(self):
        return Destination(ToolsSatodimeSlotMenuView, view_args=dict(slot=self.slot))

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satodime"], require_pin=False)
        if not Satochip_Connector:
            return Destination(BackStackView)

        redirect = _satodime_prepare(self, Satochip_Connector, needs_unlock=True)
        if redirect:
            return redirect

        is_testnet = _satodime_is_testnet(self)
        cached = _satodime_cached_slot(self.controller, self.slot)
        state, _coin, _address = cached if cached else (SATODIME_SLOT_UNKNOWN, None, None)

        if state != SATODIME_SLOT_SEALED:
            self.run_screen(
                WarningScreen,
                title=_("Slot {}").format(self.slot),
                status_headline=None,
                text=_("This slot cannot be unsealed\nfrom its current state."),
                show_back_button=True,
            )
            return self._done()

        if not _satodime_unseal_warning(self, _("Unseal Slot")):
            return self._done()

        self.loading_screen = LoadingScreenThread(text=_("Unsealing Slot") + "\n\n\n\n\n\n")
        self.loading_screen.start()
        (_unused, sw1, sw2, _unused, _priv_list) = Satochip_Connector.satodime_unseal_key(self.slot)
        self.loading_screen.stop()

        if sw1 != 0x90 or sw2 != 0x00:
            redirect = _satodime_handle_unlock_error(self, sw1, sw2)
            if redirect:
                return redirect
            self.run_screen(
                WarningScreen,
                title=_("Unseal Failed"),
                status_headline=None,
                text=format_sw_error(sw1, sw2),
                show_back_button=True,
            )
            return self._done()

        # Update the cache: the slot is now unsealed (address is unchanged).
        if self.controller.satodime_slot_cache:
            _s, coin, address = self.controller.satodime_slot_cache["slots"][self.slot]
            self.controller.satodime_slot_cache["slots"][self.slot] = (
                SATODIME_SLOT_UNSEALED, coin, address,
            )

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Unsealed"),
            status_headline=None,
            text=_("Slot {} is now unsealed.\nIt can never be re-sealed.").format(self.slot),
            show_back_button=False,
        )

        return self._done()


class ToolsSatodimeSignTxView(View):
    """Sign a Bitcoin PSBT with this slot's key.

    On a Sealed slot unsealing is part of signing (irreversible, so warned); on an
    already-Unsealed slot the revealed key is read directly.
    """

    def __init__(self, slot: int = 0):
        super().__init__()
        self.slot = slot

    def _done(self):
        return Destination(ToolsSatodimeSlotMenuView, view_args=dict(slot=self.slot))

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread
        from seedsigner.models.wif import WIFKey
        from seedsigner.views.scan_views import ScanPSBTView

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satodime"], require_pin=False)
        if not Satochip_Connector:
            return Destination(BackStackView)

        redirect = _satodime_prepare(self, Satochip_Connector, needs_unlock=True)
        if redirect:
            return redirect

        is_testnet = _satodime_is_testnet(self)
        cached = _satodime_cached_slot(self.controller, self.slot)
        state, coin, _address = cached if cached else (SATODIME_SLOT_UNKNOWN, None, None)

        # The PSBT flow below is a Bitcoin transaction signer.
        if coin is None or coin.slip44 != satodime_coins.SLIP44_BTC:
            self.run_screen(
                WarningScreen,
                title=_("Not Bitcoin"),
                status_headline=None,
                text=_("Signing only works with\nBitcoin slots."),
                show_back_button=True,
            )
            return self._done()

        if state == SATODIME_SLOT_SEALED:
            if not _satodime_unseal_warning(self, _("Sign & Unseal")):
                return self._done()
            loading_text = _("Unsealing Slot") + "\n\n\n\n\n\n"
            fetcher = lambda: Satochip_Connector.satodime_unseal_key(self.slot)
        elif state == SATODIME_SLOT_UNSEALED:
            loading_text = _("Loading Key") + "\n\n\n\n\n\n"
            fetcher = lambda: Satochip_Connector.satodime_get_privkey(self.slot)
        else:
            self.run_screen(
                WarningScreen,
                title=_("Slot {}").format(self.slot),
                status_headline=None,
                text=_("This slot cannot be used\nto sign from its current state."),
                show_back_button=True,
            )
            return self._done()

        self.loading_screen = LoadingScreenThread(text=loading_text)
        self.loading_screen.start()
        (_unused, sw1, sw2, _unused, priv_list) = fetcher()
        self.loading_screen.stop()

        if sw1 != 0x90 or sw2 != 0x00:
            redirect = _satodime_handle_unlock_error(self, sw1, sw2)
            if redirect:
                return redirect
            self.run_screen(
                WarningScreen,
                title=_("Read Failed"),
                status_headline=None,
                text=format_sw_error(sw1, sw2),
                show_back_button=True,
            )
            return self._done()

        btc = satodime_coins.COINS[satodime_coins.SLIP44_BTC]
        wif = btc.privkey(bytes(priv_list), is_testnet)
        del priv_list

        # The WIF-derived key becomes the PSBT signing seed; the standard PSBT flow
        # owns and clears controller.psbt_seed on completion / exit (AGENTS security).
        self.controller.psbt_seed = WIFKey(wif)
        wif = None

        return Destination(ScanPSBTView)


class ToolsSatodimeLoadKeyView(View):
    """Load an unsealed Bitcoin slot's WIF key into SeedSigner as the signing key.

    The key stays loaded for the session; the next PSBT the user scans will auto-select
    it as the signer. Bitcoin-only, like signing.
    """

    def __init__(self, slot: int = 0):
        super().__init__()
        self.slot = slot

    def _done(self):
        return Destination(ToolsSatodimeSlotMenuView, view_args=dict(slot=self.slot))

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread
        from seedsigner.models.wif import WIFKey

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satodime"], require_pin=False)
        if not Satochip_Connector:
            return Destination(BackStackView)

        redirect = _satodime_prepare(self, Satochip_Connector, needs_unlock=True)
        if redirect:
            return redirect

        is_testnet = _satodime_is_testnet(self)
        cached = _satodime_cached_slot(self.controller, self.slot)
        state, coin, _address = cached if cached else (SATODIME_SLOT_UNKNOWN, None, None)

        if (state != SATODIME_SLOT_UNSEALED or coin is None
                or coin.slip44 != satodime_coins.SLIP44_BTC):
            self.run_screen(
                WarningScreen,
                title=_("Not Loadable"),
                status_headline=None,
                text=_("Only an unsealed Bitcoin\nslot can be loaded."),
                show_back_button=True,
            )
            return self._done()

        self.loading_screen = LoadingScreenThread(text=_("Loading Key") + "\n\n\n\n\n\n")
        self.loading_screen.start()
        (_unused, sw1, sw2, _unused, priv_list) = Satochip_Connector.satodime_get_privkey(self.slot)
        self.loading_screen.stop()

        if sw1 != 0x90 or sw2 != 0x00:
            self.run_screen(
                WarningScreen,
                title=_("Read Failed"),
                status_headline=None,
                text=format_sw_error(sw1, sw2),
                show_back_button=True,
            )
            return self._done()

        btc = satodime_coins.COINS[satodime_coins.SLIP44_BTC]
        wif = btc.privkey(bytes(priv_list), is_testnet)
        del priv_list

        key = WIFKey(wif)
        wif = None

        # The WIF-derived key becomes the PSBT signing seed; the standard PSBT flow
        # owns and clears controller.psbt_seed on completion / exit (AGENTS security).
        self.controller.psbt_seed = key

        # Show what was loaded so the user can confirm the right slot was picked.
        pub_comp = list(key.privkey.get_public_key().sec())
        address = _satodime_address(pub_comp, btc, is_testnet)

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Key Loaded"),
            status_headline=None,
            text=_("Slot {} BTC\n{}").format(self.slot, address),
            show_back_button=False,
        )

        return self._done()


class ToolsSatodimeViewAddressView(View):
    """Show a slot's deposit address as a QR code (from cache -- zero card reads)."""

    def __init__(self, slot: int = 0):
        super().__init__()
        self.slot = slot

    def _done(self):
        return Destination(ToolsSatodimeSlotMenuView, view_args=dict(slot=self.slot))

    def run(self):
        from seedsigner.gui.screens.screen import QRDisplayScreen
        from seedsigner.models.encode_qr import GenericStaticQrEncoder

        _state, coin, address = _satodime_cached_slot(self.controller, self.slot) or (None, None, None)

        if address is None:
            if coin is None:
                self.run_screen(
                    WarningScreen,
                    title=_("Slot {}").format(self.slot),
                    status_headline=_("Unsupported Coin"),
                    text=_("This slot holds a coin\nSeedSigner can't address."),
                    show_back_button=True,
                )
            else:
                self.run_screen(
                    WarningScreen,
                    title=_("Slot {}").format(self.slot),
                    status_headline=_("No Address"),
                    text=_("Could not read an address\nfor this slot."),
                    show_back_button=True,
                )
            return self._done()

        self.run_screen(QRDisplayScreen, qr_encoder=GenericStaticQrEncoder(data=address))

        return self._done()


class ToolsSatodimeViewPrivateKeyView(View):
    """Show an unsealed slot's private key (WIF or hex) as a QR code."""

    def __init__(self, slot: int = 0):
        super().__init__()
        self.slot = slot

    def _done(self):
        return Destination(ToolsSatodimeSlotMenuView, view_args=dict(slot=self.slot))

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread, QRDisplayScreen
        from seedsigner.models.encode_qr import GenericStaticQrEncoder

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satodime"], require_pin=False)
        if not Satochip_Connector:
            return Destination(BackStackView)

        redirect = _satodime_prepare(self, Satochip_Connector, needs_unlock=True)
        if redirect:
            return redirect

        is_testnet = _satodime_is_testnet(self)
        cached = _satodime_cached_slot(self.controller, self.slot)
        state, coin, _address = cached if cached else (SATODIME_SLOT_UNKNOWN, None, None)

        if state != SATODIME_SLOT_UNSEALED:
            self.run_screen(
                WarningScreen,
                title=_("Slot {}").format(self.slot),
                status_headline=None,
                text=_("Unseal this slot first to\nview its private key."),
                show_back_button=True,
            )
            return self._done()

        if coin is None:
            # No known format for this slot's coin; refuse rather than guess.
            self.run_screen(
                WarningScreen,
                title=_("Slot {}").format(self.slot),
                status_headline=_("Unsupported Coin"),
                text=_("No private key format\nis known for this coin."),
                show_back_button=True,
            )
            return self._done()

        self.loading_screen = LoadingScreenThread(text=_("Reading Key") + "\n\n\n\n\n\n")
        self.loading_screen.start()
        (_unused, sw1, sw2, _unused, priv_list) = Satochip_Connector.satodime_get_privkey(self.slot)
        self.loading_screen.stop()

        if sw1 != 0x90 or sw2 != 0x00:
            self.run_screen(
                WarningScreen,
                title=_("Read Failed"),
                status_headline=None,
                text=format_sw_error(sw1, sw2),
                show_back_button=True,
            )
            return self._done()

        # The key's import format follows the slot's coin: WIF for the bitcoin-likes,
        # raw hex for the EVM chains. Secret shown only here; dropped as soon as the
        # display returns (AGENTS security).
        secret = coin.privkey(bytes(priv_list), is_testnet)
        del priv_list

        self.run_screen(QRDisplayScreen, qr_encoder=GenericStaticQrEncoder(data=secret))
        secret = None

        return self._done()


class ToolsSatodimeResetSlotView(View):
    """Reset an unsealed slot back to the Uninitialized state, erasing its key."""

    def __init__(self, slot: int = 0):
        super().__init__()
        self.slot = slot

    def _done(self):
        return Destination(ToolsSatodimeSlotMenuView, view_args=dict(slot=self.slot))

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satodime"], require_pin=False)
        if not Satochip_Connector:
            return Destination(BackStackView)

        redirect = _satodime_prepare(self, Satochip_Connector, needs_unlock=True)
        if redirect:
            return redirect

        is_testnet = _satodime_is_testnet(self)
        cached = _satodime_cached_slot(self.controller, self.slot)
        state = cached[0] if cached else SATODIME_SLOT_UNKNOWN

        if state != SATODIME_SLOT_UNSEALED:
            self.run_screen(
                WarningScreen,
                title=_("Slot {}").format(self.slot),
                status_headline=None,
                text=_("Only an unsealed slot\ncan be reset."),
                show_back_button=True,
            )
            return self._done()

        # Resetting abolishes the key entirely; there is no backup on the card, so say
        # it loudly: the private key itself is gone for good.
        selected = self.run_screen(
            DireWarningScreen,
            title=_("Reset Slot"),
            status_headline=None,
            text=_("This permanently erases the slot's private key.\nFunds are lost unless you backed up the key."),
            show_back_button=True,
            button_data=[ButtonOption("Reset Slot")],
        )
        if selected == RET_CODE__BACK_BUTTON:
            return self._done()

        self.loading_screen = LoadingScreenThread(text=_("Resetting Slot") + "\n\n\n\n\n\n")
        self.loading_screen.start()
        (_unused, sw1, sw2) = Satochip_Connector.satodime_reset_key(self.slot)
        self.loading_screen.stop()

        if sw1 != 0x90 or sw2 != 0x00:
            redirect = _satodime_handle_unlock_error(self, sw1, sw2)
            if redirect:
                return redirect
            self.run_screen(
                WarningScreen,
                title=_("Read Failed"),
                status_headline=None,
                text=format_sw_error(sw1, sw2),
                show_back_button=True,
            )
            return self._done()

        # Update the cache: the slot is now Uninitialized again.
        if self.controller.satodime_slot_cache:
            self.controller.satodime_slot_cache["slots"][self.slot] = (
                SATODIME_SLOT_UNINITIALIZED, None, None,
            )

        self.run_screen(
            LargeIconStatusScreen,
            title=_("Reset"),
            status_headline=None,
            text=_("Slot {} reset.\nIt can be sealed again.").format(self.slot),
            show_back_button=False,
        )

        return self._done()


class ToolsSatodimeTransferOwnershipView(View):
    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["satodime"], require_pin=False)
        if not Satochip_Connector:
            return Destination(BackStackView)

        redirect = _satodime_prepare(self, Satochip_Connector, needs_unlock=True)
        if redirect:
            return redirect

        self.loading_screen = LoadingScreenThread(text=_("Sending Command") + "\n\n\n\n\n\n")
        self.loading_screen.start()
        (_unused, sw1, sw2) = Satochip_Connector.satodime_initiate_ownership_transfer()
        self.loading_screen.stop()

        if sw1 == 0x90 and sw2 == 0x00:
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("Ownership released.\nNew owner must set up card."),
                show_back_button=False,
            )
        else:
            redirect = _satodime_handle_unlock_error(self, sw1, sw2)
            if redirect:
                return redirect
            self.run_screen(
                WarningScreen,
                title=_("Transfer Failed"),
                status_headline=None,
                text=format_sw_error(sw1, sw2),
                show_back_button=True,
            )

        return Destination(BackStackView)


class ToolsSpecterDIYView(View):
    CHANGE_PIN = ButtonOption("Change Card PIN")
    LOAD_MNEMONIC = ButtonOption("Load Mnemonic")
    SAVE_MNEMONIC = ButtonOption("Save Mnemonic")
    WIPE_MNEMONIC = ButtonOption("Wipe Seed")

    def run(self):
        button_data = [self.CHANGE_PIN, self.LOAD_MNEMONIC, self.SAVE_MNEMONIC, self.WIPE_MNEMONIC]

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title="Specter-DIY",
            is_button_text_centered=False,
            button_data=button_data,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        choice = button_data[selected_menu_num]
        if choice == self.CHANGE_PIN:
            return Destination(ToolsSpecterDIYChangePinView)
        if choice == self.LOAD_MNEMONIC:
            return Destination(ToolsJavacardLoadMnemonicView)
        if choice == self.SAVE_MNEMONIC:
            return Destination(ToolsJavacardSaveMnemonicView)
        return Destination(ToolsJavacardWipeMnemonicView)


class ToolsJavacardWipeMnemonicView(View):
    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        conn = None
        secure_channel = None
        try:
            Card, MemoryCardApplet, SecureApplet = _get_specter_card_api()
            conn = Card(SPECTER_JAVACARD_DEFAULT_AID)
            conn.connect()
            secure_applet = SecureApplet(conn)
            memory_applet = MemoryCardApplet(conn)
            secure_channel = _open_specter_secure_channel(secure_applet)
            if not _unlock_specter_card_if_needed(self, secure_applet, secure_channel):
                return Destination(BackStackView)

            existing_data = memory_applet.get_data(secure_channel)
            if not existing_data:
                self.run_screen(
                    WarningScreen,
                    title=_("No Seed Found"),
                    status_headline=None,
                    text=_("No seed data found on Specter Javacard."),
                    show_back_button=False,
                    button_data=[ButtonOption("I Understand")],
                )
                return Destination(BackStackView)

            confirm = self.run_screen(
                WarningScreen,
                title=_("Wipe Seed?"),
                status_headline=None,
                text=_("Delete stored seed data from card?"),
                show_back_button=False,
                button_data=[ButtonOption("Wipe Seed"), ButtonOption("Cancel")],
            )
            if confirm != 0:
                return Destination(BackStackView)

            loading = LoadingScreenThread(text=_("Wiping Seed") + "\n\n\n\n\n\n")
            loading.start()
            memory_applet.store_data(secure_channel, b"")
            loading.stop()

            self.run_screen(
                LargeIconStatusScreen,
                title=_("Seed Wiped"),
                status_headline=None,
                text=_("Seed data deleted from Specter Javacard"),
                show_back_button=False,
            )
            return Destination(BackStackView)
        except Exception as exc:
            self.run_screen(
                WarningScreen,
                title=_("Wipe Failed"),
                status_headline=None,
                text=str(exc),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)
        finally:
            if secure_channel is not None:
                try:
                    secure_channel.close()
                except Exception:
                    pass
            if conn is not None:
                try:
                    conn.disconnect()
                except Exception:
                    pass


class ToolsSpecterDIYChangePinView(View):
    def run(self):
        conn = None
        secure_channel = None
        try:
            Card, MemoryCardApplet, SecureApplet = _get_specter_card_api()
            conn = Card(SPECTER_JAVACARD_DEFAULT_AID)
            conn.connect()
            secure_applet = SecureApplet(conn)
            secure_channel = _open_specter_secure_channel(secure_applet)

            status = secure_applet.pin_status(secure_channel)
            pin_status = status.get("status")

            if pin_status == "bricked":
                _show_specter_card_bricked_warning(self)
                return Destination(BackStackView)

            if pin_status in ("disabled", "no_pin"):
                # PIN is not set; prompt user to set a new PIN
                new_pin = _prompt_specter_new_pin(self, _("Set New PIN"))
                if new_pin is None:
                    return Destination(BackStackView)
                if not new_pin:
                    self.run_screen(
                        WarningScreen,
                        title=_("Invalid PIN"),
                        status_headline=None,
                        text=_("PIN cannot be empty."),
                        show_back_button=False,
                        button_data=[ButtonOption("I Understand")],
                    )
                    return Destination(BackStackView)
                secure_applet.set_pin(secure_channel, new_pin.encode("utf-8"))
                self.run_screen(
                    LargeIconStatusScreen,
                    title=_("PIN Set"),
                    status_headline=None,
                    text=_("Card PIN has been set."),
                    show_back_button=False,
                )
                return Destination(BackStackView)

            # PIN is set; prompt for the current PIN once, then the new PIN.
            ret = seed_screens.SeedAddPassphraseScreen(
                title=_("Current PIN"),
                initial_keyboard=seed_screens.SeedAddPassphraseScreen.KEYBOARD__DIGITS_BUTTON_TEXT,
            ).display()
            if isinstance(ret, dict) and "is_back_button" in ret:
                return Destination(BackStackView)
            old_pin = ret.get("passphrase", "")
            if not old_pin:
                self.run_screen(
                    WarningScreen,
                    title=_("Invalid PIN"),
                    status_headline=None,
                    text=_("PIN cannot be empty."),
                    show_back_button=False,
                    button_data=[ButtonOption("I Understand")],
                )
                return Destination(BackStackView)

            new_pin = _prompt_specter_new_pin(self, _("New PIN"))
            if new_pin is None:
                return Destination(BackStackView)
            if not new_pin:
                self.run_screen(
                    WarningScreen,
                    title=_("Invalid PIN"),
                    status_headline=None,
                    text=_("PIN cannot be empty."),
                    show_back_button=False,
                    button_data=[ButtonOption("I Understand")],
                )
                return Destination(BackStackView)

            try:
                secure_applet.change_pin(secure_channel, old_pin.encode("utf-8"), new_pin.encode("utf-8"))
            except Exception as exc:
                if _is_specter_pin_error(exc):
                    _show_specter_incorrect_pin_warning(self, secure_applet, secure_channel)
                    return Destination(BackStackView)
                raise
            self.run_screen(
                LargeIconStatusScreen,
                title=_("PIN Changed"),
                status_headline=None,
                text=_("Card PIN has been changed."),
                show_back_button=False,
            )
            return Destination(BackStackView)
        except Exception as exc:
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=str(exc),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)
        finally:
            if secure_channel is not None:
                try:
                    secure_channel.close()
                except Exception:
                    pass
            if conn is not None:
                try:
                    conn.disconnect()
                except Exception:
                    pass


class ToolsSatochipDIYView(View):
    MANAGE_KEYS = ButtonOption("Card Keys")
    BUILD_APPLETS = ButtonOption("Build Applets")
    INSTALL_APPLET = ButtonOption("Install Applet")
    UNINSTALL_APPLET = ButtonOption("Uninstall Applet")
    MOUNT_STATUS = ButtonOption("Mount Status")

    def run(self):
        button_data = [
            self.BUILD_APPLETS,
            self.INSTALL_APPLET,
            self.UNINSTALL_APPLET,
            self.MANAGE_KEYS,
            self.MOUNT_STATUS,
        ]

        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Javacard DIY"),
            is_button_text_centered=False,
            button_data=button_data
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        elif button_data[selected_menu_num] == self.BUILD_APPLETS:
            # Check if ANT is available as a way of checking if the DIY tools we need are available
            from pathlib import Path
            from seedsigner.models.settings import Settings

            if Settings.is_seedsigner_os():
                ant_path = "/mnt/diy/ant/bin/ant"
            elif Settings.is_dev_board():
                ant_path = "/home/pi/Satochip-DIY/ant/bin/ant"
            else:
                ant_path = str(Path.home() / "Satochip-DIY/ant/bin/ant")

            if not os.path.exists(ant_path):
                self.run_screen(
                    WarningScreen,
                    title=_("Failed"),
                    status_headline=None,
                    text=_("DIY tools filesystem not found.\n\nRequired to build applets."),
                    show_back_button=False,
                )
                return Destination(self.__class__)
            return Destination(ToolsDIYBuildAppletsView)

        elif button_data[selected_menu_num] == self.INSTALL_APPLET:
            return Destination(ToolsDIYInstallAppletView)

        elif button_data[selected_menu_num] == self.UNINSTALL_APPLET:
            return Destination(ToolsDIYUninstallAppletView)

        elif button_data[selected_menu_num] == self.MANAGE_KEYS:
            return Destination(ToolsJavacardKeysView)

        elif button_data[selected_menu_num] == self.MOUNT_STATUS:
            return Destination(ToolsDIYMountStatusView)


class ToolsDIYMountStatusView(View):
    """Surfaces the latest diy-tools auto-mount result from /tmp/diy-mount.log.

    The OS mdev hook appends one result block per microSD insert/remove; this
    shows the last complete one (status + reason). A missing log file just
    means no mount events since boot -- informational, not an error. On a hash
    mismatch the hash that was actually found on the card (`computed`) is shown
    truncated in the middle (e.g. ``deadbeef...90abcdef``) so the user can tell
    which file they have without dumping two full 64-char hashes on screen.
    """

    # status -> (icon, color) for the result screen; unknown statuses fall back to WARNING.
    _STATUS_PRESENTATION = {
        "OK": (SeedSignerIconConstants.SUCCESS, GUIConstants.SUCCESS_COLOR),
        "REFUSED_HASH_MISMATCH": (SeedSignerIconConstants.ERROR, GUIConstants.ERROR_COLOR),
        "NOT_PRESENT": (SeedSignerIconConstants.WARNING, GUIConstants.WARNING_COLOR),
        "HASH_FILE_MISSING": (SeedSignerIconConstants.ERROR, GUIConstants.ERROR_COLOR),
        "NO_PINNED_HASH": (SeedSignerIconConstants.ERROR, GUIConstants.ERROR_COLOR),
        "MOUNT_FAILED": (SeedSignerIconConstants.ERROR, GUIConstants.ERROR_COLOR),
        "MICROSD_MOUNT_FAILED": (SeedSignerIconConstants.ERROR, GUIConstants.ERROR_COLOR),
    }

    _STATUS_HEADLINES = {
        "OK": _mft("Mounted"),
        "REFUSED_HASH_MISMATCH": _mft("Hash mismatch"),
        "NOT_PRESENT": _mft("Not present on card"),
        "HASH_FILE_MISSING": _mft("Pinned hashes missing"),
        "NO_PINNED_HASH": _mft("No pinned hash for arch"),
        "MOUNT_FAILED": _mft("Mount failed"),
        "MICROSD_MOUNT_FAILED": _mft("MicroSD not mounted"),
    }

    def run(self):
        status = read_diy_mount_status()

        if status is None:
            # No log file (or no complete block yet): nothing to report since boot.
            self.run_screen(
                LargeIconStatusScreen,
                title=_("DIY Tools"),
                status_icon_name=SeedSignerIconConstants.INFO,
                status_color=GUIConstants.INFO_COLOR,
                text=_("No mount events since boot."),
                show_back_button=True,
            )
            return Destination(BackStackView)

        icon_name, color = self._STATUS_PRESENTATION.get(
            status["status"], (SeedSignerIconConstants.WARNING, GUIConstants.WARNING_COLOR)
        )
        headline = self._STATUS_HEADLINES.get(status["status"], status["status"])

        self.run_screen(
            LargeIconStatusScreen,
            title=_("DIY Tools"),
            status_icon_name=icon_name,
            status_color=color,
            status_headline=headline,
            text=status.get("reason", ""),
            show_back_button=True,
        )

        if status["status"] == "REFUSED_HASH_MISMATCH":
            # Report the hash that was actually found on the card (truncated in
            # the middle); the expected value is not shown.
            computed = status.get("computed")
            if computed:
                self.run_screen(
                    LargeIconStatusScreen,
                    title=_("DIY Tools"),
                    status_icon_size=0,
                    status_color=color,
                    status_headline=_("Hash found on microSD"),
                    text=_truncate_hash_middle(computed),
                    show_back_button=True,
                )

        return Destination(BackStackView)


def _truncate_hash_middle(value: str, head_chars: int = 8, tail_chars: int = 8) -> str:
    """Shorten a long hash to ``head...tail`` (middle elided).

    8+3+8 chars render on a single body-font line within the 240px canvas;
    longer values would run off the edge (TextArea only breaks on spaces).
    Values too short to truncate are returned unchanged.
    """
    if len(value) <= head_chars + tail_chars + 3:
        return value
    return f"{value[:head_chars]}...{value[-tail_chars:]}"


JAVACARD_KEYS_MICROSD_FILENAME = "javacard-keys.txt"
JAVACARD_KEYS_SEEDKEEPER_PREFIX = "jc_keys_"
SPECTER_JAVACARD_DEFAULT_AID = "B00B5111CB01"


def _candidate_specter_card_paths() -> list[Path]:
    candidates: list[Path] = []
    env_path = (
        os.environ.get("SEEDSIGNER_SPECTER_CARD_PY_PATH")
        or os.environ.get("SEEDSIGNER_SPECTER_JAVACARD_PATH")
    )
    if env_path:
        candidates.append(Path(env_path).expanduser())

    repo_root = Path(__file__).resolve().parents[3]
    candidates.append(repo_root.parent / "specter-javacard" / "py")
    candidates.append(repo_root / "specter-javacard" / "py")
    return candidates


def _get_specter_card_api():
    try:
        from specter_card import Card, MemoryCardApplet, SecureApplet
        return Card, MemoryCardApplet, SecureApplet
    except Exception:
        pass

    for candidate in _candidate_specter_card_paths():
        try:
            if not candidate.exists() or not candidate.is_dir():
                continue
            candidate_str = str(candidate)
            if candidate_str not in sys.path:
                sys.path.insert(0, candidate_str)
            from specter_card import Card, MemoryCardApplet, SecureApplet
            return Card, MemoryCardApplet, SecureApplet
        except Exception:
            continue

    raise ImportError(
        "Unable to load specter_card module. Install specter-javacard py module or set SEEDSIGNER_SPECTER_CARD_PY_PATH."
    )


def _normalize_bip39_mnemonic_text(text: str) -> str:
    mnemonic = " ".join((text or "").strip().lower().split())
    if not mnemonic:
        raise ValueError(_("No mnemonic data found on card"))
    words = mnemonic.split(" ")
    if len(words) not in (12, 15, 18, 21, 24):
        raise ValueError("Stored data is not a 12/15/18/21/24-word mnemonic")
    return mnemonic


def _show_specter_card_bricked_warning(parent_view) -> None:
    parent_view.run_screen(
        WarningScreen,
        title=_("Card Locked"),
        status_headline=None,
        text=(
            _("PIN attempts exhausted. Reinstall Specter-DIY applet.\n"
            "No factory reset available.")
        ),
        show_back_button=False,
        button_data=[ButtonOption("I Understand")],
    )


def _open_specter_secure_channel(secure_applet):
    last_error = None
    for mode in ("ee", "es", "ss"):
        try:
            return secure_applet.open_secure_channel(mode=mode)
        except TypeError:
            return secure_applet.open_secure_channel()
        except Exception as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    return secure_applet.open_secure_channel()


def _specter_compact_size(value: int) -> bytes:
    if value < 0xFD:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xFFFFFFFF:
        return b"\xfe" + value.to_bytes(4, "little")
    return b"\xff" + value.to_bytes(8, "little")


def _specter_tagged_hash(tag: str, data: bytes) -> bytes:
    hashtag = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(hashtag + hashtag + data).digest()


def _specter_aead_encrypt(key: bytes, adata: bytes, plaintext: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    aes_key = _specter_tagged_hash("aes", key)
    hmac_key = _specter_tagged_hash("hmac", key)

    body = _specter_compact_size(len(adata)) + adata
    if plaintext:
        iv = os.urandom(16)
        padded = plaintext + b"\x80"
        if len(padded) % 16 != 0:
            padded += b"\x00" * (16 - (len(padded) % 16))
        enc = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
        body += iv + enc.update(padded) + enc.finalize()

    mac = hmac.new(hmac_key, body, digestmod="sha256").digest()
    return body + mac


def _serialize_specter_plaintext_blob(entropy: bytes) -> bytes:
    if len(entropy) not in (16, 20, 24, 28, 32):
        raise ValueError(_("Invalid BIP39 entropy length"))

    adata = b"sdiy\x00" + (b"\x00" * 4)
    key = b"\xcc" * 32
    tlv = b"\x02" + bytes([len(entropy)]) + entropy
    return _specter_aead_encrypt(key=key, adata=adata, plaintext=tlv)


def _is_specter_pin_error(exc: Exception) -> bool:
    err = str(exc).lower()
    return "0502" in err or "0503" in err


def _show_specter_incorrect_pin_warning(parent_view, secure_applet, secure_channel) -> None:
    attempts_left = None
    try:
        status = secure_applet.pin_status(secure_channel)
        if status.get("status") == "bricked":
            _show_specter_card_bricked_warning(parent_view)
            return
        attempts_left = status.get("attempts_left")
    except Exception:
        pass

    if isinstance(attempts_left, int):
        text = _("PIN is incorrect.\nAttempts remaining: {}").format(attempts_left)
    else:
        text = _("PIN is incorrect.")

    parent_view.run_screen(
        WarningScreen,
        title=_("Incorrect PIN"),
        status_headline=None,
        text=text,
        show_back_button=False,
        button_data=[ButtonOption("I Understand")],
    )


def _prompt_specter_pin_once(parent_view, title: str) -> str | None:
    while True:
        ret = seed_screens.SeedAddPassphraseScreen(
            title=title,
            initial_keyboard=seed_screens.SeedAddPassphraseScreen.KEYBOARD__DIGITS_BUTTON_TEXT,
        ).display()
        if isinstance(ret, dict) and "is_back_button" in ret:
            return None

        pin = ret.get("passphrase", "")
        if all(ch in "0123456789" for ch in pin):
            return pin

        selected = parent_view.run_screen(
            WarningScreen,
            title=_("Non-Numeric PIN"),
            status_headline=None,
            text=(
                _("Specter-DIY hardware supports PIN digits 0-9.\n"
                "Use this PIN anyway?")
            ),
            show_back_button=False,
            button_data=[ButtonOption("Continue"), ButtonOption("Enter Different PIN")],
        )
        if selected == 0:
            return pin


def _prompt_specter_new_pin(parent_view, title: str) -> str | None:
    """Prompt for a new Specter-DIY PIN and require re-entry to confirm."""
    while True:
        pin = _prompt_specter_pin_once(parent_view, title)
        if pin is None:
            return None

        confirm = _prompt_specter_pin_once(parent_view, _("Confirm {}").format(title))
        if confirm is None:
            return None

        if pin == confirm:
            return pin

        parent_view.run_screen(
            WarningScreen,
            title=_("PIN Mismatch"),
            status_headline=None,
            text=_("PINs did not match.\nPlease try again."),
            show_back_button=False,
            button_data=[ButtonOption("I Understand")],
        )


def _prompt_keycard_digits_once(parent_view, title: str, *, length: int, label: str) -> str | None:
    while True:
        ret = seed_screens.SeedAddPassphraseScreen(
            title=title,
            initial_keyboard=seed_screens.SeedAddPassphraseScreen.KEYBOARD__DIGITS_BUTTON_TEXT,
        ).display()
        if isinstance(ret, dict) and "is_back_button" in ret:
            return None

        value = ret.get("passphrase", "")
        if all(ch in "0123456789" for ch in value):
            if len(value) == length:
                return value

            parent_view.run_screen(
                WarningScreen,
                title=_("Invalid {} Length").format(label),
                status_headline=None,
                text=_("Keycard {} must be exactly {} digits.").format(label, length),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            continue

        parent_view.run_screen(
            WarningScreen,
            title=_("Non-Numeric {}").format(label),
            status_headline=None,
            text=_("Keycard {} must contain digits 0-9 only.").format(label),
            show_back_button=False,
            button_data=[ButtonOption("I Understand")],
        )


def _prompt_keycard_new_digits(parent_view, title: str, *, length: int, label: str) -> str | None:
    """Prompt for a new Keycard PIN/PUK and require re-entry to confirm."""
    while True:
        value = _prompt_keycard_digits_once(parent_view, title, length=length, label=label)
        if value is None:
            return None

        confirm = _prompt_keycard_digits_once(
            parent_view, _("Confirm {}").format(title), length=length, label=label
        )
        if confirm is None:
            return None

        if value == confirm:
            return value

        parent_view.run_screen(
            WarningScreen,
            title=_("{} Mismatch").format(label),
            status_headline=None,
            text=_("Entries did not match.\nPlease try again."),
            show_back_button=False,
            button_data=[ButtonOption("I Understand")],
        )


def _prompt_keycard_new_pin(parent_view, title: str) -> str | None:
    return _prompt_keycard_new_digits(parent_view, title, length=6, label="PIN")


def _prompt_keycard_new_puk(parent_view, title: str) -> str | None:
    return _prompt_keycard_new_digits(parent_view, title, length=12, label="PUK")


def _unlock_specter_card_if_needed(parent_view, secure_applet, secure_channel) -> bool:
    status = secure_applet.pin_status(secure_channel)
    if status.get("status") == "bricked":
        _show_specter_card_bricked_warning(parent_view)
        return False
    if status.get("status") in ("disabled", "unlocked", "no_pin"):
        return True
    if status.get("status") != "locked":
        return True

    ret = seed_screens.SeedAddPassphraseScreen(
        title=_("Card PIN"),
        initial_keyboard=seed_screens.SeedAddPassphraseScreen.KEYBOARD__DIGITS_BUTTON_TEXT,
    ).display()
    if isinstance(ret, dict) and "is_back_button" in ret:
        return False
    pin = ret.get("passphrase", "")
    if not pin:
        parent_view.run_screen(
            WarningScreen,
            title=_("Invalid PIN"),
            status_headline=None,
            text=_("PIN cannot be empty."),
            show_back_button=False,
            button_data=[ButtonOption("I Understand")],
        )
        return False
    try:
        secure_applet.unlock(secure_channel, pin.encode("utf-8"))
        return True
    except Exception as exc:
        if _is_specter_pin_error(exc):
            _show_specter_incorrect_pin_warning(parent_view, secure_applet, secure_channel)
            return False
        raise


def _normalize_javacard_key(value: str) -> str:
    cleaned = re.sub(r"\s+", "", value or "")
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 32:
        raise ValueError(_("Key must be 32 hex characters"))
    if not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        raise ValueError(_("Key must be 32 hex characters"))
    return cleaned.upper()


def _parse_javacard_keys(text: str) -> dict:
    if not text:
        raise ValueError(_("No key data provided"))

    labels = {
        "key": "key",
        "single": "key",
        "enc": "enc",
        "key-enc": "enc",
        "key_enc": "enc",
        "mac": "mac",
        "key-mac": "mac",
        "key_mac": "mac",
        "dek": "dek",
        "key-dek": "dek",
        "key_dek": "dek",
    }

    labeled = {}
    tokens = []

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue

        match = re.match(r"^([A-Za-z0-9_-]+)\s*[:=]\s*(.+)$", line)
        if match:
            label = match.group(1).strip().lower()
            if label in labels:
                labeled[labels[label]] = _normalize_javacard_key(match.group(2))
                continue

        parts = line.split()
        if len(parts) == 2 and parts[0].lower() in labels:
            labeled[labels[parts[0].lower()]] = _normalize_javacard_key(parts[1])
        else:
            tokens.extend(parts)

    if labeled:
        if "key" in labeled:
            if any(k in labeled for k in ("enc", "mac", "dek")):
                raise ValueError(_("Single key cannot be mixed with key set"))
            return {"type": "single", "key": labeled["key"]}
        missing = [k for k in ("enc", "mac", "dek") if k not in labeled]
        if missing:
            raise ValueError(_("Key set requires ENC, MAC, and DEK"))
        return {
            "type": "set",
            "enc": labeled["enc"],
            "mac": labeled["mac"],
            "dek": labeled["dek"],
        }

    if len(tokens) == 1:
        return {"type": "single", "key": _normalize_javacard_key(tokens[0])}
    if len(tokens) == 3:
        return {
            "type": "set",
            "enc": _normalize_javacard_key(tokens[0]),
            "mac": _normalize_javacard_key(tokens[1]),
            "dek": _normalize_javacard_key(tokens[2]),
        }

    raise ValueError(_("Unrecognized key format"))


def _format_javacard_keys(keys: dict) -> str:
    if keys["type"] == "single":
        return f"{keys['key']}\n"
    return f"ENC={keys['enc']}\nMAC={keys['mac']}\nDEK={keys['dek']}\n"


def _format_gp_key_args(keys: dict, flag: str) -> str:
    if keys["type"] == "single":
        return f"{flag} {keys['key']}"
    return (
        f"{flag}-enc {keys['enc']} "
        f"{flag}-mac {keys['mac']} "
        f"{flag}-dek {keys['dek']}"
    )


def _decode_seedkeeper_text(secret_dict: dict) -> str:
    raw = binascii.unhexlify(secret_dict["secret"])
    if len(raw) >= 2 and int.from_bytes(raw[:2], "big") == len(raw[2:]):
        data = raw[2:]
    elif len(raw) >= 1 and raw[0] == len(raw[1:]):
        data = raw[1:]
    else:
        data = raw
    return data.decode("utf-8")


class ToolsJavacardKeysView(View):
    LOAD_KEYS = ButtonOption("Load Keys")
    SAVE_KEYS = ButtonOption("Save Keys")
    UNLOCK_CARD = ButtonOption("Unlock Card")
    LOCK_CARD = ButtonOption("Lock Card")
    CLEAR_KEYS = ButtonOption("Clear Loaded Keys")

    def run(self):
        button_data = [
            self.LOAD_KEYS,
            self.SAVE_KEYS,
            self.UNLOCK_CARD,
            self.LOCK_CARD,
            self.CLEAR_KEYS,
        ]
        selected_menu_num = self.run_screen(
            ButtonListScreen,
            title=_("Javacard Keys"),
            is_button_text_centered=False,
            button_data=button_data,
        )

        if selected_menu_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        choice = button_data[selected_menu_num]
        if choice == self.LOAD_KEYS:
            return Destination(ToolsJavacardLoadKeysView)
        if choice == self.SAVE_KEYS:
            return Destination(ToolsJavacardSaveKeysView)
        if choice == self.UNLOCK_CARD:
            return Destination(ToolsJavacardUnlockCardView)
        if choice == self.LOCK_CARD:
            return Destination(ToolsJavacardLockCardView)
        return Destination(ToolsJavacardClearKeysView)


class ToolsJavacardLoadMnemonicView(View):
    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        conn = None
        secure_channel = None
        try:
            Card, MemoryCardApplet, SecureApplet = _get_specter_card_api()
            conn = Card(SPECTER_JAVACARD_DEFAULT_AID)
            conn.connect()
            secure_applet = SecureApplet(conn)
            memory_applet = MemoryCardApplet(conn)
            secure_channel = _open_specter_secure_channel(secure_applet)
            if not _unlock_specter_card_if_needed(self, secure_applet, secure_channel):
                return Destination(BackStackView)

            loading = LoadingScreenThread(text=_("Loading Mnemonic") + "\n\n\n\n\n\n")
            loading.start()
            raw = memory_applet.get_data(secure_channel)
            loading.stop()
            if not raw:
                self.run_screen(
                    WarningScreen,
                    title=_("No Mnemonic Found"),
                    status_headline=None,
                    text=_("No data found on Specter Javacard."),
                    show_back_button=False,
                    button_data=[ButtonOption("I Understand")],
                )
                return Destination(BackStackView)

            decoded = memory_applet.decode_diy_data(secure_channel)
            mnemonic_text = decoded.get("mnemonic")
            if not mnemonic_text:
                entropy = decoded.get("entropy")
                if entropy:
                    from embit import bip39
                    mnemonic_text = bip39.mnemonic_from_bytes(entropy)
            if not mnemonic_text:
                raise ValueError(_("Stored data could not be decoded as Specter-DIY mnemonic"))

            mnemonic_text = _normalize_bip39_mnemonic_text(mnemonic_text)
            mnemonic_words = mnemonic_text.split(" ")
            self.controller.storage.init_pending_mnemonic(num_words=len(mnemonic_words))
            for i, word in enumerate(mnemonic_words):
                self.controller.storage.update_pending_mnemonic(word, i)
            self.controller.storage.convert_pending_mnemonic_to_pending_seed(
                wordlist_language_code=self.settings.get_value(SettingsConstants.SETTING__WORDLIST_LANGUAGE),
            )
            return Destination(SeedFinalizeView)
        except InvalidSeedException:
            self.run_screen(
                WarningScreen,
                title=_("Invalid Mnemonic"),
                status_headline=None,
                text=_("Stored data is not a valid BIP39 mnemonic."),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)
        except Exception as exc:
            self.run_screen(
                WarningScreen,
                title=_("Load Failed"),
                status_headline=None,
                text=str(exc),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)
        finally:
            if secure_channel is not None:
                try:
                    secure_channel.close()
                except Exception:
                    pass
            if conn is not None:
                try:
                    conn.disconnect()
                except Exception:
                    pass


class ToolsJavacardSaveMnemonicView(View):
    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        bip39_seeds: list[tuple[int, Seed]] = []
        for i, seed in enumerate(self.controller.storage.seeds):
            if type(seed) is Seed:
                bip39_seeds.append((i, seed))

        if not bip39_seeds:
            self.run_screen(
                WarningScreen,
                title=_("No BIP39 Seed"),
                status_headline=None,
                text=_("Load a BIP39 seed before saving."),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)

        selected_seed = bip39_seeds[0][1]
        if len(bip39_seeds) > 1:
            options = []
            for _unused, seed in bip39_seeds:
                fingerprint = seed.get_fingerprint(self.settings.get_value(SettingsConstants.SETTING__NETWORK))
                options.append(ButtonOption(fingerprint, SeedSignerIconConstants.FINGERPRINT))
            selected = self.run_screen(
                ButtonListScreen,
                title=_("Select Seed"),
                is_button_text_centered=False,
                button_data=options,
                show_back_button=True,
            )
            if selected == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)
            selected_seed = bip39_seeds[selected][1]

        mnemonic_text = " ".join(selected_seed.mnemonic_list).strip()
        conn = None
        secure_channel = None
        try:
            from embit import bip39

            Card, MemoryCardApplet, SecureApplet = _get_specter_card_api()
            conn = Card(SPECTER_JAVACARD_DEFAULT_AID)
            conn.connect()
            secure_applet = SecureApplet(conn)
            memory_applet = MemoryCardApplet(conn)
            secure_channel = _open_specter_secure_channel(secure_applet)
            if not _unlock_specter_card_if_needed(self, secure_applet, secure_channel):
                return Destination(BackStackView)

            status = secure_applet.pin_status(secure_channel)
            existing_data = memory_applet.get_data(secure_channel)

            if status.get("status") in ("disabled", "no_pin") and not existing_data:
                new_pin = _prompt_specter_new_pin(self, _("Create PIN"))
                if new_pin is None:
                    return Destination(BackStackView)
                if not new_pin:
                    self.run_screen(
                        WarningScreen,
                        title=_("Invalid PIN"),
                        status_headline=None,
                        text=_("PIN cannot be empty."),
                        show_back_button=False,
                        button_data=[ButtonOption("I Understand")],
                    )
                    return Destination(BackStackView)
                secure_applet.set_pin(secure_channel, new_pin.encode("utf-8"))

            if existing_data:
                overwrite = self.run_screen(
                    WarningScreen,
                    title=_("Overwrite Data?"),
                    status_headline=None,
                    text=_("Card already has data. Overwrite it?"),
                    show_back_button=False,
                    button_data=[ButtonOption("Overwrite"), ButtonOption("Abort Save")],
                )
                if overwrite != 0:
                    return Destination(BackStackView)

            entropy = bip39.mnemonic_to_bytes(mnemonic_text)
            payload = _serialize_specter_plaintext_blob(entropy)

            loading = LoadingScreenThread(text=_("Saving Mnemonic") + "\n\n\n\n\n\n")
            loading.start()
            memory_applet.store_data(secure_channel, payload)
            loading.stop()

            self.run_screen(
                LargeIconStatusScreen,
                title=_("Saved"),
                status_headline=None,
                text=_("Mnemonic saved to Specter Javacard"),
                show_back_button=False,
            )
            return Destination(BackStackView)
        except Exception as exc:
            self.run_screen(
                WarningScreen,
                title=_("Save Failed"),
                status_headline=None,
                text=str(exc),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)
        finally:
            if secure_channel is not None:
                try:
                    secure_channel.close()
                except Exception:
                    pass
            if conn is not None:
                try:
                    conn.disconnect()
                except Exception:
                    pass


class ToolsJavacardLoadKeysView(View):
    ENTER_SINGLE = ButtonOption("Enter Single Key")
    ENTER_SET = ButtonOption("Enter Key Set")
    FROM_MICROSD = ButtonOption("From MicroSD")
    FROM_SEEDKEEPER = ButtonOption("From Seedkeeper")
    GENERATE_SINGLE = ButtonOption("Generate Single Key")
    GENERATE_SET = ButtonOption("Generate Key Set")

    def _show_loaded(self, key_type: str):
        self.run_screen(
            LargeIconStatusScreen,
            title=_("Keys Loaded"),
            status_headline=None,
            text=key_type,
            show_back_button=False,
        )

    def _prompt_key(self, title: str) -> str | None:
        ret_dict = ToolsTextQRTextEntryScreen(textToEncode="", title=title).display()
        if "is_back_button" in ret_dict:
            return None
        try:
            return _normalize_javacard_key(ret_dict["textToEncode"])
        except ValueError as exc:
            self.run_screen(
                WarningScreen,
                title=_("Invalid Key"),
                status_headline=None,
                text=str(exc),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return None

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread
        import secrets

        if self.controller.javacard_keys:
            self.run_screen(
                WarningScreen,
                title=_("Keys Already Loaded"),
                status_headline=None,
                text=(
                    _("Loading a key will overwrite the currently loaded key. "
                    "Ensure it is backed up if you used it to lock cards.")
                ),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )

        button_data = [
            self.FROM_MICROSD,
            self.FROM_SEEDKEEPER,
            self.GENERATE_SINGLE,
            self.GENERATE_SET,
            self.ENTER_SINGLE,
            self.ENTER_SET,
        ]
        selected = self.run_screen(
            ButtonListScreen,
            title=_("Load Keys"),
            is_button_text_centered=False,
            button_data=button_data,
        )
        if selected == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        choice = button_data[selected]
        if choice == self.ENTER_SINGLE:
            key = self._prompt_key(_("Single Key"))
            if key is None:
                return Destination(BackStackView)
            self.controller.javacard_keys = {"type": "single", "key": key}
            self._show_loaded(_("Single key loaded"))
            return Destination(BackStackView)

        if choice == self.ENTER_SET:
            enc = self._prompt_key(_("ENC Key"))
            if enc is None:
                return Destination(BackStackView)
            mac = self._prompt_key(_("MAC Key"))
            if mac is None:
                return Destination(BackStackView)
            dek = self._prompt_key(_("DEK Key"))
            if dek is None:
                return Destination(BackStackView)
            self.controller.javacard_keys = {"type": "set", "enc": enc, "mac": mac, "dek": dek}
            self._show_loaded(_("Key set loaded"))
            return Destination(BackStackView)

        if choice == self.FROM_MICROSD:
            key_path = MicroSD.get_microsd_dir() / JAVACARD_KEYS_MICROSD_FILENAME
            if not key_path.exists():
                self.run_screen(
                    WarningScreen,
                    title=_("Missing File"),
                    status_headline=None,
                    text=_("{} not found on MicroSD").format(JAVACARD_KEYS_MICROSD_FILENAME),
                    show_back_button=False,
                    button_data=[ButtonOption("I Understand")],
                )
                return Destination(BackStackView)
            try:
                keys = _parse_javacard_keys(key_path.read_text())
            except Exception as exc:
                self.run_screen(
                    WarningScreen,
                    title=_("Invalid File"),
                    status_headline=None,
                    text=str(exc),
                    show_back_button=False,
                    button_data=[ButtonOption("I Understand")],
                )
                return Destination(BackStackView)
            self.controller.javacard_keys = keys
            self._show_loaded(_("Keys loaded from MicroSD"))
            return Destination(BackStackView)

        if choice == self.FROM_SEEDKEEPER:
            Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["seedkeeper"])
            if not Satochip_Connector:
                return Destination(BackStackView)
            loading = LoadingScreenThread(text=_("Listing Secrets") + "\n\n\n\n\n\n")
            loading.start()
            headers = Satochip_Connector.seedkeeper_list_secret_headers()
            loading.stop()

            entries = []
            buttons = []
            for header in headers:
                stype = SEEDKEEPER_DIC_TYPE.get(header["type"], hex(header["type"]))
                rights = SEEDKEEPER_DIC_EXPORT_RIGHTS.get(header["export_rights"], hex(header["export_rights"]))
                label = header["label"]
                if (
                    stype == "Data"
                    and rights == "Plaintext export allowed"
                    and label.startswith(JAVACARD_KEYS_SEEDKEEPER_PREFIX)
                ):
                    entries.append(header)
                    display_label = label[len(JAVACARD_KEYS_SEEDKEEPER_PREFIX):] or label
                    buttons.append(ButtonOptionWithoutTranslation(display_label))

            if not entries:
                self.run_screen(
                    WarningScreen,
                    title=_("No Keys Found"),
                    status_headline=None,
                    text=_("No javacard keys stored on Seedkeeper"),
                    show_back_button=False,
                    button_data=[ButtonOption("I Understand")],
                )
                return Destination(BackStackView)

            selected = self.run_screen(
                ButtonListScreen,
                title=_("Select Keys"),
                is_button_text_centered=False,
                button_data=buttons,
                show_back_button=True,
            )
            if selected == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)

            loading = LoadingScreenThread(text=_("Loading Keys") + "\n\n\n\n\n\n")
            loading.start()
            secret_dict = Satochip_Connector.seedkeeper_export_secret(entries[selected]["id"], None)
            loading.stop()
            try:
                keys_text = _decode_seedkeeper_text(secret_dict)
                keys = _parse_javacard_keys(keys_text)
            except Exception as exc:
                self.run_screen(
                    WarningScreen,
                    title=_("Invalid Keys"),
                    status_headline=None,
                    text=str(exc),
                    show_back_button=False,
                    button_data=[ButtonOption("I Understand")],
                )
                return Destination(BackStackView)

            self.controller.javacard_keys = keys
            self._show_loaded(_("Keys loaded from Seedkeeper"))
            return Destination(BackStackView)

        if choice == self.GENERATE_SINGLE:
            key = secrets.token_bytes(16).hex().upper()
            self.controller.javacard_keys = {"type": "single", "key": key}
            self._show_loaded(_("Single key generated"))
            return Destination(BackStackView)

        keys = {
            "type": "set",
            "enc": secrets.token_bytes(16).hex().upper(),
            "mac": secrets.token_bytes(16).hex().upper(),
            "dek": secrets.token_bytes(16).hex().upper(),
        }
        self.controller.javacard_keys = keys
        self._show_loaded(_("Key set generated"))
        return Destination(BackStackView)


class ToolsJavacardSaveKeysView(View):
    TO_MICROSD = ButtonOption("To MicroSD")
    TO_SEEDKEEPER = ButtonOption("To Seedkeeper")

    def _require_keys(self):
        if not self.controller.javacard_keys:
            self.run_screen(
                WarningScreen,
                title=_("No Keys Loaded"),
                status_headline=None,
                text=_("Load keys before saving."),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return False
        return True

    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread

        if not self._require_keys():
            return Destination(BackStackView)

        button_data = [self.TO_MICROSD, self.TO_SEEDKEEPER]
        selected = self.run_screen(
            ButtonListScreen,
            title=_("Save Keys"),
            is_button_text_centered=False,
            button_data=button_data,
        )
        if selected == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        keys_text = _format_javacard_keys(self.controller.javacard_keys)
        choice = button_data[selected]

        if choice == self.TO_MICROSD:
            key_path = MicroSD.get_microsd_dir() / JAVACARD_KEYS_MICROSD_FILENAME
            try:
                key_path.write_text(keys_text)
            except Exception as exc:
                self.run_screen(
                    WarningScreen,
                    title=_("Save Failed"),
                    status_headline=None,
                    text=str(exc),
                    show_back_button=False,
                    button_data=[ButtonOption("I Understand")],
                )
                return Destination(BackStackView)

            self.run_screen(
                LargeIconStatusScreen,
                title=_("Saved"),
                status_headline=None,
                text=_("Saved to {}").format(JAVACARD_KEYS_MICROSD_FILENAME),
                show_back_button=False,
            )
            return Destination(BackStackView)

        Satochip_Connector = seedkeeper_utils.init_satochip(self, init_card_filter=["seedkeeper"])
        if not Satochip_Connector:
            return Destination(BackStackView)

        data_bytes = keys_text.encode("utf-8")
        status = Satochip_Connector.card_get_status()[3]
        if status["protocol_minor_version"] == 1:
            if len(data_bytes) > 255:
                self.run_screen(
                    WarningScreen,
                    title=_("Error"),
                    status_headline=None,
                    text=_("Key data too large for Seedkeeper v1"),
                    show_back_button=False,
                    button_data=[ButtonOption("I Understand")],
                )
                return Destination(BackStackView)
            secret_list = [len(data_bytes)] + list(data_bytes)
        else:
            secret_list = list(len(data_bytes).to_bytes(2, "big")) + list(data_bytes)

        ret_dict = ToolsTextQRTextEntryScreen(textToEncode="", title=_("Secret Name")).display()
        if "is_back_button" in ret_dict:
            return Destination(BackStackView)
        entered_name = ret_dict["textToEncode"].strip()
        if not entered_name:
            self.run_screen(
                WarningScreen,
                title=_("Invalid Name"),
                status_headline=None,
                text=_("Secret name cannot be empty."),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)
        label = f"{JAVACARD_KEYS_SEEDKEEPER_PREFIX}{entered_name}"
        header = Satochip_Connector.make_header(
            "Data", "Plaintext export allowed", label
        )
        secret_dic = {"header": header, "secret_list": secret_list}

        try:
            fits, required_bytes, free_bytes = seedkeeper_utils.ensure_seedkeeper_capacity(
                Satochip_Connector, secret_dic
            )
        except Exception as exc:
            self.run_screen(
                WarningScreen,
                title=_("Error"),
                status_headline=None,
                text=str(exc),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)

        if not fits:
            self.run_screen(
                WarningScreen,
                title=_("Not Enough Space"),
                status_headline=None,
                text=seedkeeper_utils.format_seedkeeper_space_error(required_bytes, free_bytes),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)

        try:
            loading = LoadingScreenThread(text=_("Saving Keys") + "\n\n\n\n\n\n")
            loading.start()
            Satochip_Connector.seedkeeper_import_secret(secret_dic)
            loading.stop()
            screen = LargeIconStatusScreen
            msg = _("Keys saved to Seedkeeper")
        except UnexpectedSW12Error as exc:
            loading.stop()
            screen = WarningScreen
            msg = seedkeeper_utils.describe_seedkeeper_error(exc, Satochip_Connector)
        except Exception:
            loading.stop()
            screen = WarningScreen
            msg = _("Failed to save keys")

        self.run_screen(
            screen,
            title=_("Result"),
            status_headline=None,
            text=msg,
            show_back_button=False,
            button_data=[ButtonOption("Done")],
        )
        return Destination(BackStackView)


class ToolsJavacardUnlockCardView(View):
    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread
        keys = self.controller.javacard_keys
        if not keys:
            self.run_screen(
                WarningScreen,
                title=_("No Keys Loaded"),
                status_headline=None,
                text=_("Load keys before unlocking."),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)

        confirm = self.run_screen(
            WarningScreen,
            title=_("Unlock Card"),
            status_headline=None,
            text=_("This will set the card back to the default dev key."),
            show_back_button=True,
            button_data=[ButtonOption("Continue")],
        )
        if confirm == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        unlocking_error = None
        try:
            import pygp
            # The spinner must stop before any result screen is drawn, so
            # the `with` block covers only the card operations.
            with LoadingScreenThread(text=_("Unlocking Card")) as self.loading_screen:
                pygp.terminal()
                pygp.card()
        
                # Get the actual keys based on key type (single vs set)
                if keys.get("type") == "single":
                    enc_key = keys.get('key')
                    mac_key = keys.get('key')
                    dek_key = keys.get('key')
                else:  # type == "set"
                    enc_key = keys.get('enc')
                    mac_key = keys.get('mac')
                    dek_key = keys.get('dek')
        
                # Validate keys
                for key_name, key_value in [('enc', enc_key), ('mac', mac_key), ('dek', dek_key)]:
                    if not key_value:
                        raise ValueError(_("Missing key: {}").format(key_name))
                    if not isinstance(key_value, str):
                        raise TypeError(f"Key {key_name} is not a string: {type(key_value)}")
                    # Validate hex format
                    try:
                        int(key_value, 16)
                    except ValueError:
                        raise ValueError(_("Key {} contains invalid hex characters").format(key_name))
        
                # Unlock: authenticate with the LOADED keys and set back to DEFAULT
                pygp.auth(enc_key=enc_key, mac_key=mac_key, dek_key=dek_key, keysetversion="00", securitylevel=pygp.SECURITY_LEVEL_C_DEC_C_MAC)
                DEFAULT_GP_KEY = "404142434445464748494A4B4C4D4E4F"
                pygp.set_key(f"01/1/DES/{DEFAULT_GP_KEY}")
                pygp.set_key(f"01/2/DES/{DEFAULT_GP_KEY}")
                pygp.set_key(f"01/3/DES/{DEFAULT_GP_KEY}")
                pygp.put_scp_key("01", replace=True)
        except BaseException as e:
            # PyGP <=0.2a raised bare BaseException, so `except Exception`
            # let ordinary card errors escape and kill the app.
            unlocking_error = seedkeeper_utils.pygp_format_error(e)[:100]
            logger.error(f"Unlocking Card failed: {str(e)}")

        if unlocking_error:
            self.run_screen(WarningScreen, title=_("Failed"), status_headline=None, text=unlocking_error, show_back_button=False)
        else:
            self.run_screen(LargeIconStatusScreen, title=_("Success"), status_headline=None, text=_("Card Unlocked"), show_back_button=False)

        seedkeeper_utils.restart_pn532(self.settings.get_value(SettingsConstants.SETTING__SMARTCARD_INTERFACES))

        return Destination(BackStackView)


class ToolsJavacardLockCardView(View):
    def run(self):
        from seedsigner.gui.screens.screen import LoadingScreenThread
        keys = self.controller.javacard_keys
        if not keys:
            self.run_screen(
                WarningScreen,
                title=_("No Keys Loaded"),
                status_headline=None,
                text=_("Load keys before locking."),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)

        confirm = self.run_screen(
            WarningScreen,
            title=_("Lock Card"),
            status_headline=None,
            text=_("Make sure you have saved these keys before locking."),
            show_back_button=True,
            button_data=[ButtonOption("Continue")],
        )
        if confirm == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        locking_error = None
        try:
            import pygp
            # The spinner must stop before any result screen is drawn, so
            # the `with` block covers only the card operations.
            with LoadingScreenThread(text=_("Locking Card")) as self.loading_screen:
                pygp.terminal()
                pygp.card()
        
                # Get the actual keys based on key type (single vs set)
                if keys.get("type") == "single":
                    enc_key = keys.get('key')
                    mac_key = keys.get('key')
                    dek_key = keys.get('key')
                else:  # type == "set"
                    enc_key = keys.get('enc')
                    mac_key = keys.get('mac')
                    dek_key = keys.get('dek')
        
                # Validate keys
                for key_name, key_value in [('enc', enc_key), ('mac', mac_key), ('dek', dek_key)]:
                    if not key_value:
                        raise ValueError(_("Missing key: {}").format(key_name))
                    if not isinstance(key_value, str):
                        raise TypeError(f"Key {key_name} is not a string: {type(key_value)}")
                    # Validate hex format
                    try:
                        int(key_value, 16)
                    except ValueError:
                        raise ValueError(_("Key {} contains invalid hex characters").format(key_name))
        
                # Lock: authenticate with DEFAULT keys and set to the LOADED keys
                DEFAULT_GP_KEY = "404142434445464748494A4B4C4D4E4F"
                pygp.auth(enc_key=DEFAULT_GP_KEY, mac_key=DEFAULT_GP_KEY, dek_key=DEFAULT_GP_KEY, keysetversion="00", securitylevel=pygp.SECURITY_LEVEL_C_DEC_C_MAC)
                pygp.set_key(f"01/1/DES/{enc_key.upper()}")
                pygp.set_key(f"01/2/DES/{mac_key.upper()}")
                pygp.set_key(f"01/3/DES/{dek_key.upper()}")
                pygp.put_scp_key("01", replace=True)
        except BaseException as e:
            # PyGP <=0.2a raised bare BaseException, so `except Exception`
            # let ordinary card errors escape and kill the app.
            locking_error = seedkeeper_utils.pygp_format_error(e)[:100]
            logger.error(f"Locking Card failed: {str(e)}")

        if locking_error:
            self.run_screen(WarningScreen, title=_("Failed"), status_headline=None, text=locking_error, show_back_button=False)
        else:
            self.run_screen(LargeIconStatusScreen, title=_("Success"), status_headline=None, text=_("Card Locked"), show_back_button=False)

        seedkeeper_utils.restart_pn532(self.settings.get_value(SettingsConstants.SETTING__SMARTCARD_INTERFACES))

        return Destination(BackStackView)


class ToolsJavacardClearKeysView(View):
    def run(self):
        if not self.controller.javacard_keys:
            self.run_screen(
                WarningScreen,
                title=_("No Keys Loaded"),
                status_headline=None,
                text=_("No keys are currently loaded."),
                show_back_button=False,
                button_data=[ButtonOption("I Understand")],
            )
            return Destination(BackStackView)

        confirm = self.run_screen(
            WarningScreen,
            title=_("Clear Loaded Keys"),
            status_headline=None,
            text=_("Ensure any keys used to lock a card are saved before clearing."),
            show_back_button=True,
            button_data=[ButtonOption("Continue")],
        )
        if confirm == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        self.controller.javacard_keys = None
        self.run_screen(
            LargeIconStatusScreen,
            title=_("Cleared"),
            status_headline=None,
            text=_("Loaded keys cleared."),
            show_back_button=False,
        )
        return Destination(BackStackView)


# --- JavaCard applet build (generated from trusted constants) -----------------
# A user-supplied `javacard-build.xml` on the microSD is NEVER executed: ANT
# build files are effectively arbitrary code (they can run <exec>, <script>,
# <delete>, etc.), and the old flow even ran them with `sudo`. Customization is
# now limited to a strictly-validated `javacard-build.json` parameter file; the
# actual build XML is always generated here from hard-coded toolchain paths.
_JAVACARD_BUILD_CONF_FILENAME = "javacard-build.json"

_JAVACARD_TASKDEF_CLASSPATH = {
    "seedsigner_os": "/mnt/diy/Satochip-DIY/lib/ant-javacard.jar",
    "dev_board": "/home/pi/Satochip-DIY/lib/ant-javacard.jar",
    "other": str(Path.home() / "Satochip-DIY" / "lib" / "ant-javacard.jar"),
}

_JAVACARD_JCKIT = {
    "seedsigner_os": "/mnt/diy/Satochip-DIY/sdks/jc304_kit",
    "dev_board": "/home/pi/Satochip-DIY/sdks/jc304_kit",
    "other": str(Path.home() / "Satochip-DIY" / "sdks" / "jc304_kit"),
}

# Per-platform root of the Satochip-DIY toolchain (sources/jckit are relative).
_JAVACARD_TOOLCHAIN_ROOT = {
    "seedsigner_os": "/mnt/diy/Satochip-DIY",
    "dev_board": "/home/pi/Satochip-DIY",
    "other": str(Path.home() / "Satochip-DIY"),
}

# Allowed applets and their trusted defaults. `sources_rel` and `applet_class`
# are fixed; only `aid`/`version` can be overridden via the validated config.
_JAVACARD_APPLETS = {
    "satochip": {
        "sources_rel": "applets/satochip/src/org/satochip/applet",
        "applet_class": "org.satochip.applet.CardEdge",
        "aid": "5361746F43686970",
        "version": "0.1",
        "out": "SatoChip-built-0.12.cap",
    },
    "seedkeeper": {
        "sources_rel": "applets/seedkeeper/src/main/java/org/seedkeeper/applet",
        "applet_class": "org.seedkeeper.applet.SeedKeeper",
        "aid": "536565644b6565706572",
        "version": "0.2",
        "out": "SeedKeeper-built-0.2.cap",
    },
    "satodime": {
        "sources_rel": "applets/satodime/src/org/satodime/applet",
        "applet_class": "org.satodime.applet.Satodime",
        "aid": "5361746f44696d65",
        "version": "0.1",
        "out": "SatoDime-built-0.1.2.cap",
    },
    "satochip-thd89": {
        "sources_rel": "applets/satochip-thd89/src/org/satochip/applet",
        "applet_class": "org.satochip.applet.CardEdge",
        "aid": "5361746F43686970",
        "version": "0.1",
        "out": "SatoChip-THD89-built-0.12.cap",
    },
    "seedkeeper-thd89": {
        "sources_rel": "applets/seedkeeper-thd89/src/main/java/org/seedkeeper/applet",
        "applet_class": "org.seedkeeper.applet.SeedKeeper",
        "aid": "536565644b6565706572",
        "version": "0.2",
        "out": "SeedKeeper-THD89-built-0.2.cap",
    },
    "satodime-thd89": {
        "sources_rel": "applets/satodime-thd89/src/org/satodime/applet",
        "applet_class": "org.satodime.applet.Satodime",
        "aid": "5361746f44696d65",
        "version": "0.1",
        "out": "SatoDime-THD89-built-0.1.2.cap",
    },
}


def _javacard_platform_key() -> str:
    from seedsigner.models.settings import Settings

    if Settings.is_seedsigner_os():
        return "seedsigner_os"
    if Settings.is_dev_board():
        return "dev_board"
    return "other"


def _validate_javacard_aid(value) -> str | None:
    """Return the package AID as uppercase hex, or None if it can't be used.

    An AID is 5-16 bytes. The build appends a byte ("00") to form the applet instance
    AID, so the package AID can be 15 at most.
    """
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){5,15}", cleaned):
        return None
    return cleaned.upper()


def _validate_javacard_version(value) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if re.fullmatch(r"\d+\.\d+", value):
        return value
    return None


def _load_javacard_build_config(microsd_dir: Path, rejected: list = None) -> dict:
    """Return a safe build config from an allowlisted microSD parameter file.

    Only the keys ``applets`` (a list of known applet names) and ``overrides``
    (per-applet ``aid``/``version``) are honored. Everything else is ignored,
    and a missing or malformed file falls back to building every applet with its
    trusted defaults. The returned dict maps applet name -> spec dict and never
    contains user-controlled paths or tasks.

    ``rejected`` collects the names of the applets to be built that have an invalid
    ``aid`` or ``version``. Those keep the default value.
    """
    config = {name: dict(spec) for name, spec in _JAVACARD_APPLETS.items()}

    conf_path = microsd_dir / _JAVACARD_BUILD_CONF_FILENAME
    if not conf_path.is_file():
        return config

    try:
        with open(conf_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as e:
        logger.warning("Ignoring invalid %s: %s", conf_path.name, e)
        return config

    if isinstance(data, dict) and isinstance(data.get("applets"), list):
        wanted = {str(a).strip() for a in data["applets"]}
        selected = {name for name in _JAVACARD_APPLETS if name in wanted}
    else:
        selected = set(_JAVACARD_APPLETS.keys())

    overrides = data.get("overrides") if isinstance(data, dict) else None
    if isinstance(overrides, dict):
        for name, ov in overrides.items():
            if name not in _JAVACARD_APPLETS or not isinstance(ov, dict):
                continue
            spec = config[name]
            aid = _validate_javacard_aid(ov.get("aid"))
            if aid is not None:
                spec["aid"] = aid
            version = _validate_javacard_version(ov.get("version"))
            if version is not None:
                spec["version"] = version
            invalid = ("aid" in ov and aid is None) or ("version" in ov and version is None)
            if rejected is not None and invalid and name in selected:
                rejected.append(name)

    return {name: spec for name, spec in config.items() if name in selected}


def _generate_javacard_build_xml(config: dict, platform_key: str, output_dir: Path) -> str:
    """Generate a trusted ANT build file.

    The output is built only from the validated ``config`` and hard-coded
    toolchain paths. It can never contain arbitrary tasks such as ``<exec>`` or
    ``<script>``; the only ``taskdef`` points at the trusted ``ant-javacard.jar``.
    """
    classpath = _JAVACARD_TASKDEF_CLASSPATH[platform_key]
    root = _JAVACARD_TOOLCHAIN_ROOT[platform_key]
    jckit = _JAVACARD_JCKIT[platform_key]

    caps = []
    for spec in config.values():
        sources = f"{root}/{spec['sources_rel']}"
        output = f"{output_dir}/{spec['out']}"
        # Applet instance AID = package AID + "00" (matches the original templates).
        applet_aid = spec["aid"] + "00"
        caps.append(
            "    <javacard>\n"
            f'      <cap jckit="{jckit}" aid="{spec["aid"]}" version="{spec["version"]}" '
            f'output="{output}" sources="{sources}">\n'
            f'        <applet class="{spec["applet_class"]}" aid="{applet_aid}"/>\n'
            "      </cap>\n"
            "    </javacard>"
        )
    caps_xml = "\n".join(caps)

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<project name="Satochip-DIY" default="build" basedir=".">\n'
        "  <description>SeedSigner-generated JavaCard build (trusted template).</description>\n"
        f'  <taskdef name="javacard" classname="pro.javacard.ant.JavaCard" classpath="{classpath}"/>\n'
        '  <target name="build">\n'
        f"{caps_xml}\n"
        "  </target>\n"
        "</project>\n"
    )


class ToolsDIYBuildAppletsView(View):
    def run(self):
        from subprocess import run
        import os
        from seedsigner.gui.screens.screen import LoadingScreenThread
        from seedsigner.hardware.microsd import MicroSD

        microsd_dir = MicroSD.get_microsd_dir()

        rejected = []
        config = _load_javacard_build_config(microsd_dir, rejected)
        if rejected:
            # Don't let a typo pass for a custom build
            ret = self.run_screen(
                WarningScreen,
                title=_("Warning"),
                status_headline=None,
                # TRANSLATOR_NOTE: {} is one or more smartcard applet names from the user's build settings file
                text=_("Invalid ID or version for {}. Using the default.").format(", ".join(rejected)),
                show_back_button=True,
                button_data=[ButtonOption("Continue")],
            )
            if ret == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)

        self.loading_screen = LoadingScreenThread(text=_("Building Applets") + "\n\n\n\n\n\n" + _("(This takes a while)"))
        self.loading_screen.start()

        # Output goes to the microSD javacard-cap dir (user-writable, no sudo).
        cap_dir = microsd_dir / "javacard-cap"
        try:
            os.makedirs(cap_dir, exist_ok=True)
        except OSError:
            pass

        platform_key = _javacard_platform_key()
        build_xml = _generate_javacard_build_xml(config, platform_key, cap_dir)

        # Write the generated (trusted) build file to a TEMP location. We never
        # read or execute a user-supplied javacard-build.xml from the microSD.
        with tempfile.NamedTemporaryFile(
            "w", suffix=".xml", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(build_xml)
            tmp_path = tmp.name

        try:
            if platform_key == "seedsigner_os":
                # Preserve the prior JAVA_HOME used by the SeedSigner OS image.
                os.environ["JAVA_HOME"] = "/mnt/diy/jdk"

            if platform_key == "seedsigner_os":
                ant_path = "/mnt/diy/ant/bin/ant"
            elif platform_key == "dev_board":
                ant_path = "/home/pi/Satochip-DIY/ant/bin/ant"
            else:
                ant_path = str(Path.home() / "Satochip-DIY" / "ant" / "bin" / "ant")

            # No `sudo`: building applets requires no root privileges, and
            # running as root would let a build file (or a bug) touch the OS.
            commandString = [ant_path, "-f", tmp_path]

            data = run(commandString, capture_output=True, text=True)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

        logger.info(data)

        self.loading_screen.stop()

        if "BUILD SUCCESSFUL" in data.stdout:
            self.run_screen(
                LargeIconStatusScreen,
                title=_("Success"),
                status_headline=None,
                text=_("Applets Built"),
                show_back_button=False,
            )
        else:
            self.run_screen(
                WarningScreen,
                title=_("Failed"),
                status_headline=None,
                text=data.stderr.replace("\n", " "),
                show_back_button=False,
            )

        return Destination(BackStackView)

def _get_internal_cap_dir() -> Path:
    """Return the internal javacard-cap directory. Extracted as a module-level
    function so tests can monkeypatch it to isolate from the real filesystem."""
    return Path(__file__).resolve().parents[3] / "javacard-cap"


class ToolsDIYInstallAppletView(View):
    """Install a .cap applet from either the internal repo folder or the MicroSD card.

    Searches both locations and merges the results. Files present in both
    locations are prefixed with ``(Internal)`` or ``(MicroSD)`` to disambiguate.
    If the MicroSD javacard-cap directory is absent the view falls back to the
    internal folder only.
    """

    def run(self):
        from subprocess import run
        import os
        import secrets
        from pathlib import Path
        from seedsigner.gui.screens.screen import LoadingScreenThread
        from seedsigner.hardware.microsd import MicroSD

        internal_cap_dir = _get_internal_cap_dir()
        microsd_cap_dir = MicroSD.get_microsd_dir() / "javacard-cap"

        # Collect .cap files from each source
        internal_files = set()
        if internal_cap_dir.is_dir():
            for f in internal_cap_dir.iterdir():
                if f.is_file() and f.suffix.lower() == ".cap":
                    internal_files.add(f.name)

        microsd_files = set()
        if microsd_cap_dir.is_dir():
            try:
                for f in os.listdir(microsd_cap_dir):
                    if f.lower().endswith(".cap"):
                        microsd_files.add(f)
            except OSError:
                pass  # MicroSD absent or unreadable – silently skip

        # Build combined button list with prefixes for duplicates
        cap_entries = []  # list of (display_name, source_dir, filename)
        both = internal_files & microsd_files

        # Internal-only files first (alphabetical)
        for name in sorted(internal_files - microsd_files):
            cap_entries.append((name, str(internal_cap_dir), name))
        # Files in both sources – prefixed
        for name in sorted(both):
            cap_entries.append((f"(Internal) {name}", str(internal_cap_dir), name))
            cap_entries.append((f"(MicroSD) {name}", str(microsd_cap_dir), name))
        # MicroSD-only files last (alphabetical)
        for name in sorted(microsd_files - internal_files):
            cap_entries.append((name, str(microsd_cap_dir), name))

        if not cap_entries:
            self.run_screen(
                WarningScreen,
                title=_("No Applets Found"),
                status_headline=None,
                text=_("No .cap files found.\n\nPlace .cap files in javacard-cap/ on the MicroSD card."),
                show_back_button=False,
            )
            return Destination(BackStackView)

        cap_file_buttons = [ButtonOptionWithoutTranslation(entry[0]) for entry in cap_entries]

        selected_file_num = self.run_screen(
            ButtonListScreen,
            title=_("Select Applet"),
            is_button_text_centered=False,
            button_data=cap_file_buttons,
        )

        if selected_file_num == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        _display_name, cap_dir, applet_file = cap_entries[selected_file_num]
        logger.info("Selected: %s (from %s)", applet_file, cap_dir)

        if "seedkeeper" in applet_file.lower():
            storage_options = [
                ButtonOption("4 KB", return_data="0FFF"),
                ButtonOption("8 KB (default)", return_data="1FFF"),
                ButtonOption("16 KB", return_data="3FFF"),
                ButtonOption("32 KB", return_data="7FFF"),
                ButtonOption("64 KB", return_data="FFFF"),
            ]

            selected_storage_num = self.run_screen(
                ButtonListScreen,
                title=_("Select Storage"),
                is_button_text_centered=False,
                button_data=storage_options,
                selected_button=1,
            )

            if selected_storage_num == RET_CODE__BACK_BUTTON:
                return Destination(BackStackView)

            selected_option = storage_options[selected_storage_num]
            storage_param = selected_option.return_data or "1FFF"

        cap_path = None
        self.loading_screen = LoadingScreenThread(text=_("Installing Applet"))
        self.loading_screen.start()
        try:
            import pygp
            pygp.terminal()
            pygp.card()
            
            # Always establish secure channel, using provided keys or default test key
            DEFAULT_GP_KEY = "404142434445464748494A4B4C4D4E4F"
            try:
                if self.controller.javacard_keys:
                    keys = self.controller.javacard_keys
                    if keys.get("type") == "single":
                        pygp.auth(enc_key=keys.get('key'), mac_key=keys.get('key'), dek_key=keys.get('key'), keysetversion="00", securitylevel=pygp.SECURITY_LEVEL_C_MAC)
                    else:  # type == "set"
                        pygp.auth(enc_key=keys.get('enc'), mac_key=keys.get('mac'), dek_key=keys.get('dek'), keysetversion="00", securitylevel=pygp.SECURITY_LEVEL_C_MAC)
                    logger.info("Card authentication successful with custom keys")
                else:
                    # No custom keys provided, try default test key
                    pygp.auth(enc_key=DEFAULT_GP_KEY, mac_key=DEFAULT_GP_KEY, dek_key=DEFAULT_GP_KEY, keysetversion="00", securitylevel=pygp.SECURITY_LEVEL_C_MAC)
                    logger.info("Card authentication successful with default key")
            except BaseException as e:
                logger.warning(f"Card authentication failed: {str(e)}, attempting install anyway")
            
            cap_path = f"{cap_dir}/{applet_file}"
            
            ndef_conflict_detected = False
            
            if "smartpgp" in applet_file.lower():
                serial_hex = secrets.token_bytes(4).hex().upper()
                aid = f"D276000124010304C0FE{serial_hex}0000"
                logger.info("SmartPGP AID: %s", aid)
                result = pygp.install_capfile(cap_path, instance_aids=[aid])
                success_text = _("Applet Installed\nSerial: {}").format(serial_hex)
            elif "seedkeeper" in applet_file.lower():
                result = pygp.install_capfile(cap_path, application_specific_parameters=storage_param)
                success_text = _("Applet Installed")
            else:
                result = pygp.install_capfile(cap_path)
                success_text = _("Applet Installed")
            
            # Handle both old return format (list) and new format (dict)
            if isinstance(result, dict):
                ndef_conflict_detected = result.get('ndef_skipped', False)
            else:
                # Fallback for older PyGP versions that return list
                ndef_conflict_detected = False

            self.loading_screen.stop()
            
            # Inform user if PyGP reported NDEF conflict handling
            if ndef_conflict_detected:
                self.run_screen(
                    WarningScreen,
                    title=_("Info"),
                    status_headline=None,
                    text=_("NDEF applet was automatically skipped to avoid conflicts."),
                    show_back_button=False,
                )
            
            self.run_screen(LargeIconStatusScreen, title=_("Success"), status_headline=None, text=success_text, show_back_button=False)
            
        except BaseException as e:
            # PyGP <=0.2a raised bare BaseException, so `except Exception` let
            # ordinary card errors escape and kill the app.
            self.loading_screen.stop()
            error_msg = seedkeeper_utils.pygp_format_error(e)[:100]
            logger.error(f"Install failed: {str(e)}")
            self.run_screen(WarningScreen, title=_("Failed"), status_headline=None, text=error_msg, show_back_button=False)
            # Try to uninstall if it failed partially. cap_path is only bound
            # once the applet file has been chosen; a failure before that (e.g.
            # pygp.card() surfacing SCARD_E_NOT_TRANSACTED) would otherwise
            # raise UnboundLocalError here instead of reporting the real error.
            if cap_path is not None and ("0x6444" in str(e) or "0x6F00" in str(e) or "SCARD_E_NOT_TRANSACTED" in str(e)):
                rollback_ok = False
                try:
                    with LoadingScreenThread(text=_("Uninstalling Applet")) as self.loading_screen:
                        pkg_aid = pygp.get_cap_info(cap_path).get_aid()
                        pygp.delete_package(pkg_aid)
                    rollback_ok = True
                except BaseException as rollback_error:
                    logger.error(f"Rollback failed: {str(rollback_error)}")

                if rollback_ok:
                    self.run_screen(WarningScreen, title=_("Failed"), status_headline=None, text=_("Mis-Installed Applet Uninstalled"), show_back_button=False)

        finally:
            seedkeeper_utils.restart_pn532(self.settings.get_value(SettingsConstants.SETTING__SMARTCARD_INTERFACES))

        return Destination(BackStackView)


class ToolsDIYUninstallAppletView(View):
    def run(self):
        from subprocess import run
        import os
        from seedsigner.gui.screens.screen import LoadingScreenThread

        ret = self.run_screen(
            WarningScreen,
            title=_("Warning"),
            status_headline=None,
            text=_("Uninstalling an applet will wipe ALL data associated with it. (This cannot be undone)"),
            show_back_button=True,
        )

        if ret == RET_CODE__BACK_BUTTON:
            return Destination(BackStackView)

        package_aids = None
        error_message = None

        try:
            import pygp
            # The spinner must stop before any result screen is drawn, so the
            # `with` block covers only the card operations.
            with LoadingScreenThread(text=_("Checking Installed Applets")) as self.loading_screen:
                pygp.terminal()
                pygp.card()
            
                # Always try to establish secure channel first, like the CLI does
                # This is required for get_status() to return the full package list
                # Use provided keys or fall back to default test key
                DEFAULT_GP_KEY = "404142434445464748494A4B4C4D4E4F"
                try:
                    if self.controller.javacard_keys:
                        keys = self.controller.javacard_keys
                        if keys.get("type") == "single":
                            pygp.auth(enc_key=keys.get('key'), mac_key=keys.get('key'), dek_key=keys.get('key'), keysetversion="00", securitylevel=pygp.SECURITY_LEVEL_C_MAC)
                        else:  # type == "set"
                            pygp.auth(enc_key=keys.get('enc'), mac_key=keys.get('mac'), dek_key=keys.get('dek'), keysetversion="00", securitylevel=pygp.SECURITY_LEVEL_C_MAC)
                        logger.info("Card authentication successful with custom keys")
                    else:
                        # No custom keys provided, try default test key
                        pygp.auth(enc_key=DEFAULT_GP_KEY, mac_key=DEFAULT_GP_KEY, dek_key=DEFAULT_GP_KEY, keysetversion="00", securitylevel=pygp.SECURITY_LEVEL_C_MAC)
                        logger.info("Card authentication successful with default key")
                except BaseException as e:
                    # Authentication failed - log warning but continue
                    # Some operations might still work without secure channel
                    logger.warning(f"Card authentication failed: {str(e)}, attempting to list packages anyway")

                try:
                    # Get the list of loaded package AIDs from pygp (public API)
                    # Note: This requires secure channel to be established (via auth above)
                    package_aids = pygp.get_loaded_package_aids()
                    logger.info(f"Loaded package AIDs: {package_aids}")
                except BaseException as e:
                    logger.warning(f"Could not list packages: {str(e)}")
                    # Leaving package_aids as None here used to fall all the way
                    # through to the menu with no feedback at all, so the button
                    # looked like it simply did nothing.
                    error_message = seedkeeper_utils.pygp_format_error(e)
        except BaseException as e:
            # PyGP <=0.2a raised bare BaseException, so `except Exception` let
            # ordinary card errors escape and kill the app.
            error_message = seedkeeper_utils.pygp_format_error(e)
            logger.error(f"Smartcard error: {error_message}")

        if error_message:
            self.run_screen(WarningScreen, title=_("Smartcard Error"), status_headline=None, text=error_message[:100], show_back_button=False)
            return Destination(BackStackView)

        if package_aids is not None:
            installed_applets_aids = []
            installed_applets_list = []

            # Get module-to-package mapping
            try:
                module_map = pygp.get_package_module_map()
            except BaseException as e:
                module_map = {}
                logger.warning(f"Could not get module map: {str(e)}")
            
            # Also get installed applications to verify NDEF is actually instantiated
            try:
                installed_apps = pygp.get_installed_application_aids()
            except BaseException as e:
                installed_apps = []
                logger.warning(f"Could not get installed apps: {str(e)}")
            
            # The NDEF application AID (the actual instantiated app)
            NDEF_APP_AID = 'D2760000850101'
            ndef_is_active = NDEF_APP_AID in [aid.upper() for aid in installed_apps]
            
            # Known NDEF module AIDs - mark packages containing these with "+NDEF"
            ndef_module_aids = (
                'A000000804000102',      # Keycard NDEF
                '536565644B656570657201', # SeedKeeper NDEF
            )
            
            # If NDEF is active, identify all packages containing NDEF modules
            packages_with_ndef = set()
            if ndef_is_active:
                for ndef_module_aid in ndef_module_aids:
                    provider_pkg = module_map.get(ndef_module_aid.upper())
                    if provider_pkg:
                        packages_with_ndef.add(provider_pkg.upper())

            for aid in package_aids:
                # Ignore system packages
                if aid in ['A0000001515350', 'A00000016443446F634C697465', 'A0000000620204', 'A0000000620202','D00000000002','4B4D313031']:
                    continue
                
                name = aid
                if aid == 'A00000052721010141504558': name="Apex TOTP"
                if aid == 'D27600012401': name="SmartPGP"
                if aid == 'B00B5111CB': name="SpecterDIY"
                if aid == 'A0000008040001': 
                    name="Keycard"
                    # Show "+NDEF" if this package contains NDEF modules and NDEF is active
                    if aid.upper() in packages_with_ndef:
                        name = "Keycard+NDEF"
                if aid == 'A0000008040002': name="Keycard Math"
                if aid == 'A000000804000101': name="Keycard Applet"
                if aid == 'A000000804000102': name="Keycard NDEF"
                if aid == 'A000000804000103': name="Keycard Cash"
                if aid == 'A000000804000104': name="Keycard Ident"
                if aid == '536565644B6565706572': 
                    name="SeedKeeper"
                    # Show "+NDEF" if this package contains NDEF modules and NDEF is active
                    if aid.upper() in packages_with_ndef:
                        name = "SeedKeeper+NDEF"
                if aid == '536565644B656570657200': 
                    name="SeedKeeper"
                    # Show "+NDEF" if this package contains NDEF modules and NDEF is active
                    if aid.upper() in packages_with_ndef:
                        name = "SeedKeeper+NDEF"
                if aid == '536565644B656570657201': name="SeedKeeper NDEF"
                if aid == '5361746F43686970': name="Satochip"
                if aid == '5361746F44696D65': name="SatoDime"

                installed_applets_list.append(ButtonOptionWithoutTranslation(name))
                installed_applets_aids.append(aid)

            if len(installed_applets_list) > 0:
                selected_applet_num = self.run_screen(
                    ButtonListScreen,
                    title=_("Select Applet"),
                    is_button_text_centered=False,
                    button_data=installed_applets_list
                )

                if selected_applet_num == RET_CODE__BACK_BUTTON:
                    return Destination(BackStackView)

                applet_aid = installed_applets_aids[selected_applet_num]

                uninstall_error = None
                try:
                    # The spinner must stop before any result screen is drawn,
                    # so the `with` block covers only the card operations.
                    with LoadingScreenThread(text=_("Uninstalling Applet")) as self.loading_screen:
                        pygp.terminal()
                        pygp.card()

                        # Always establish secure channel for delete operations
                        DEFAULT_GP_KEY = "404142434445464748494A4B4C4D4E4F"
                        try:
                            if self.controller.javacard_keys:
                                keys = self.controller.javacard_keys
                                if keys.get("type") == "single":
                                    pygp.auth(enc_key=keys.get('key'), mac_key=keys.get('key'), dek_key=keys.get('key'), keysetversion="00", securitylevel=pygp.SECURITY_LEVEL_C_MAC)
                                else:  # type == "set"
                                    pygp.auth(enc_key=keys.get('enc'), mac_key=keys.get('mac'), dek_key=keys.get('dek'), keysetversion="00", securitylevel=pygp.SECURITY_LEVEL_C_MAC)
                                logger.info("Card authentication successful with custom keys")
                            else:
                                # No custom keys provided, try default test key
                                pygp.auth(enc_key=DEFAULT_GP_KEY, mac_key=DEFAULT_GP_KEY, dek_key=DEFAULT_GP_KEY, keysetversion="00", securitylevel=pygp.SECURITY_LEVEL_C_MAC)
                                logger.info("Card authentication successful with default key")
                        except BaseException as e:
                            logger.warning(f"Card authentication failed: {str(e)}, attempting delete anyway")

                        pygp.delete_package(applet_aid)
                except BaseException as e:
                    # PyGP <=0.2a raised bare BaseException, so `except Exception`
                    # let ordinary card errors escape and kill the app.
                    logger.error(f"Uninstall failed: {str(e)}")
                    uninstall_error = seedkeeper_utils.pygp_format_error(e)[:100]

                if uninstall_error:
                    self.run_screen(
                        WarningScreen,
                        title=_("Failed"),
                        status_headline=None,
                        text=uninstall_error,
                        show_back_button=False,
                    )
                else:
                    self.run_screen(
                        LargeIconStatusScreen,
                        title=_("Success"),
                        status_headline=None,
                        text=_("Applet Uninstalled"),
                        show_back_button=False,
                    )

            else:
                self.run_screen(
                    WarningScreen,
                    title=_("Notice"),
                    status_headline=None,
                    text=_("No Applets to Uninstall"),
                    show_back_button=False,
                    button_data=[ButtonOption("Continue")]
                )

        seedkeeper_utils.restart_pn532(self.settings.get_value(SettingsConstants.SETTING__SMARTCARD_INTERFACES))

        return Destination(ToolsSatochipDIYView)

# Backward-compatible re-exports for the microSD views
from .microsd_views import (  # noqa: F401
    find_sd_card_device,
    ToolsMicroSDMenuView,
    ToolsMicroSDFlashView,
    ToolsMicroSDVerifyWarningView,
    ToolsMicroSDVerifyView,
    ToolsMicroSDWipeZeroView,
    ToolsMicroSDWipeRandomView,
)


