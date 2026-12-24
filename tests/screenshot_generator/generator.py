import embit
import os
import pathlib
import pytest
import random
import sys
import time
import shamir_mnemonic
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from PIL import ImageFont
from unittest.mock import Mock, patch, MagicMock

from embit.psbt import PSBT, OutputScope
from embit.script import Script

from seedsigner.helpers.version import Version, VersionUtils

# Prevent importing modules w/Raspi hardware dependencies.
# These must precede any SeedSigner imports.
sys.modules['seedsigner.hardware.displays.st7789_mpy'] = MagicMock()
sys.modules['seedsigner.hardware.displays.ili9341'] = MagicMock()
sys.modules['seedsigner.views.screensaver.ScreensaverScreen'] = MagicMock()
sys.modules['RPi'] = MagicMock()
sys.modules['RPi.GPIO'] = MagicMock()
sys.modules['seedsigner.hardware.buttons'] = MagicMock()
# NOTE: the camera module itself must stay real so CameraConnectionError is a
# real exception class (CameraConnectionErrorView / UnhandledExceptionView need
# it); the fork's camera module guards all of its hardware imports. VideoStream
# is stubbed instead so no camera backend is ever opened.
sys.modules['seedsigner.hardware.pivideostream'] = MagicMock()
sys.modules['seedsigner.hardware.microsd'] = MagicMock()

from seedsigner.controller import Controller
from seedsigner.gui.renderer import Renderer
from seedsigner.gui.screens.screen import BaseScreen
from seedsigner.gui.screens.seed_screens import SeedAddPassphraseScreen
from seedsigner.gui.screens.tools_screens import ToolsTextQRTextEntryScreen
from seedsigner.gui.toast import RemoveSDCardToastManagerThread, SDCardStateChangeToastManagerThread
from seedsigner.gui.toast import DefaultToast, InfoToast, SuccessToast, WarningToast, ErrorToast, DireWarningToast
from seedsigner.hardware.microsd import MicroSD
from seedsigner.helpers import embit_utils
from seedsigner.models.decode_qr import DecodeQR
from seedsigner.models.encode_qr import BaseQrEncoder
from seedsigner.models.psbt_parser import OPCODES, PSBTParser, RiskWarning
from seedsigner.models.qr_type import QRType
from seedsigner.models.seed import Seed, Slip39Seed
from seedsigner.models.settings import Settings
from seedsigner.models.settings_definition import SettingsConstants, SettingsDefinition
from seedsigner.views import (MainMenuView, PowerOptionsView, RestartView, RemoveMicroSDWarningView, NotYetImplementedView, UnhandledExceptionView, 
    psbt_views, seed_views, settings_views, tools_views, scan_views,
    smartcard_views, password_generator_views, microsd_views, gpg_views)
from seedsigner.views import resign_views
from seedsigner.helpers import secure_boot_tools
from seedsigner.views.screensaver import OpeningSplashView
from seedsigner.views.view import CameraConnectionErrorView, NetworkMismatchErrorView, OptionDisabledView, PowerOffView

from .utils import ScreenshotComplete, ScreenshotConfig, ScreenshotRenderer
from psbt_testing_util import op_return_script

import warnings; warnings.warn = lambda *args, **kwargs: None

# Dynamically generate a pytest test run for each locale
@pytest.mark.parametrize("locale", [x for x, y in SettingsConstants.get_detected_languages()])
def test_generate_all(locale, target_locale):
    """
    `target_locale` is a fixture created in conftest.py via the `--locale` command line arg.

    Optionally skips all other locales.
    """
    if target_locale and locale != target_locale:
        pytest.skip(f"Skipping {locale}")
    
    if not ImageFont.core.HAVE_RAQM:
        # We can't generate pixel-perfect screenshots that match what gets rendered on
        # the device if we don't have libraqm.
        pytest.fail("libraqm is not installed.")
    
    generate_screenshots(locale)



"""**************************************************************************************
    Set up global test data that will be re-used across a variety of screenshots and for
    all locales.
**************************************************************************************"""
# Single sig ("abandon" test wallet) tx; 1mil sat input, 1 external output, 1 self-transfer, 1 change output, 400 sat fee
BASE64_SINGLE_SIG_PSBT = """cHNidP8BAJACAAAAAT8SmJzLhTMNgtn9QOmBmet0nnqqIJpsgpgBN5JWNJCxAQAAAAD9////A5CfBwAAAAAAFgAULzSqHPAKU7BVopGgOn1F8KaYi1KQ0AMAAAAAABYAFGQh2ztS8DzX4kGVKUKQhFPrlNNIkNADAAAAAAAWABRvoBZQCjxqc367Jg4t3KeLqSNFWGYAAABPAQQ1h88DDvSxr4AAAAA8jCA37kwWIdoNNI21EWNwmmItDSg43ebYQZxR9jAcYgO4jg++P2RjN+2TvAwPO4Q/z30lieXsiEdU5kAgJ6iQtBBzxdoKVAAAgAEAAIAAAACAAAEAcQIAAAABF84F9MpvLC1H3Cyews1xoNZ4ch3uJMu8jonehCIqmScAAAAAAP3///8CM6/2KQEAAAAWABQQumvlzzcWsGXBNIOliqXTvr9YxEBCDwAAAAAAFgAU0MSj7wnpl7bpnjl+UY/j5BoRjKFNAAAAAQEfQEIPAAAAAAAWABTQxKPvCemXtumeOX5Rj+PkGhGMoQEDBAEAAAAiBgLnqyU3tdSelwMJquBunknzbOHJ/rvUTsjg0cygtPnDGRhzxdoKVAAAgAEAAIAAAACAAAAAAAAAAAAAIgIDXUnszVTQCZ5DZ2J3x6bUYl1hHaiKXfSb+VF6d5Gnd6UYc8XaClQAAIABAACAAAAAgAEAAAAAAAAAAAAiAgPu7SBaaQIv7UpioCRX82mbGcBr90v4AazG2a6EvBap4RhzxdoKVAAAgAEAAIAAAACAAAAAAAEAAAAA"""

BASE64_MULTISIG_PSBT = """cHNidP8BAP06AQIAAAAC5l4E3oEjI+H0im8t/K2nLmF5iJFdKEiuQs8ESveWJKcAAAAAAP3///8iBZMRhYIq4s/LmnTmKBi79M8ITirmsbO++63evK4utwAAAAAA/f///wZYQuoDAAAAACIAIAW5jm3UnC5fyjKCUZ8LTzjENtb/ioRTaBMXeSXsB3n+bK2fCgAAAAAWABReJY7akT1+d+jx475yBRWORdBd7VxbUgUAAAAAFgAU4wj9I/jB3GjNQudNZAca+7g9R16iWtYOAAAAABYAFIotPApLZlfscg8f3ppKqO3qA5nv7BnMFAAAAAAiACAs6SGc8qv4FwuNl0G0SpMZG8ODUEk5RXiWUcuzzw5iaRSfAhMAAAAAIgAgW0f5QxQIgVCGQqKzsvfkXZjUxdFop5sfez6Pt8mUbmZ1AgAAAAEAkgIAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD/////BQIRAgEB/////wJAvkAlAAAAACIAIIRPoo2LvkrwrhrYFhLhlP43izxbA4Eo6Y6iFFiQYdXRAAAAAAAAAAAmaiSqIant4vYcP3HR3v0/qZnfo2lTdVxpBol5mWK0i+vYNpdOjPkAAAAAAQErQL5AJQAAAAAiACCET6KNi75K8K4a2BYS4ZT+N4s8WwOBKOmOohRYkGHV0QEFR1EhArGhNdUqlR4BAOLGTMrY2ZJYTQNRudp7fU7i8crRJqgEIQNDxn7PjUzvsP6KYw4s7dmoZE0qO1K6MaM+2ScRZ7hyxFKuIgYCsaE11SqVHgEA4sZMytjZklhNA1G52nt9TuLxytEmqAQcc8XaCjAAAIABAACAAAAAgAIAAIAAAAAAAwAAACIGA0PGfs+NTO+w/opjDizt2ahkTSo7Uroxoz7ZJxFnuHLEHCK94akwAACAAQAAgAAAAIACAACAAAAAAAMAAAAAAQCSAgAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP////8FAhACAQH/////AkC+QCUAAAAAIgAghE+ijYu+SvCuGtgWEuGU/jeLPFsDgSjpjqIUWJBh1dEAAAAAAAAAACZqJKohqe3i9hw/cdHe/T+pmd+jaVN1XGkGiXmZYrSL69g2l06M+QAAAAABAStAvkAlAAAAACIAIIRPoo2LvkrwrhrYFhLhlP43izxbA4Eo6Y6iFFiQYdXRAQVHUSECsaE11SqVHgEA4sZMytjZklhNA1G52nt9TuLxytEmqAQhA0PGfs+NTO+w/opjDizt2ahkTSo7Uroxoz7ZJxFnuHLEUq4iBgKxoTXVKpUeAQDixkzK2NmSWE0DUbnae31O4vHK0SaoBBxzxdoKMAAAgAEAAIAAAACAAgAAgAAAAAADAAAAIgYDQ8Z+z41M77D+imMOLO3ZqGRNKjtSujGjPtknEWe4csQcIr3hqTAAAIABAACAAAAAgAIAAIAAAAAAAwAAAAABAUdRIQJ5XLCBS0hdo4NANq4lNhimzhyHj7dvObmPAwNj8L2xASEC9mwwoH28/WHnxbb6z05sJ/lHuvrLs/wOooHgFn5ulI1SriICAnlcsIFLSF2jg0A2riU2GKbOHIePt285uY8DA2PwvbEBHCK94akwAACAAQAAgAAAAIACAACAAQAAAAEAAAAiAgL2bDCgfbz9YefFtvrPTmwn+Ue6+suz/A6igeAWfm6UjRxzxdoKMAAAgAEAAIAAAACAAgAAgAEAAAABAAAAAAAAAAEBR1EhAgpbWcEh7rgvRE5UaCcqzWL/TR1B/DS8UeZsKVEvuKLrIQOwLg0emiQbbxafIh69Xjtpj4eclsMhKq1y/7vYDdE7LVKuIgICCltZwSHuuC9ETlRoJyrNYv9NHUH8NLxR5mwpUS+4ouscc8XaCjAAAIABAACAAAAAgAIAAIAAAAAABQAAACICA7AuDR6aJBtvFp8iHr1eO2mPh5yWwyEqrXL/u9gN0TstHCK94akwAACAAQAAgAAAAIACAACAAAAAAAUAAAAAAQFHUSECk50GLh/YhZaLJkDq/dugU3H/WvE6rTgQuY6N57pI4ykhA/H8MdLVP9SA/Hg8l3hvibSaC1bCBzwz7kTW+rsEZ8uFUq4iAgKTnQYuH9iFlosmQOr926BTcf9a8TqtOBC5jo3nukjjKRxzxdoKMAAAgAEAAIAAAACAAgAAgAAAAAAGAAAAIgID8fwx0tU/1ID8eDyXeG+JtJoLVsIHPDPuRNb6uwRny4UcIr3hqTAAAIABAACAAAAAgAIAAIAAAAAABgAAAAA="""
mnemonic_12b = ["abandon"] * 11 + ["about"]
seed_12b = Seed(mnemonic=mnemonic_12b, wordlist_language_code=SettingsConstants.WORDLIST_LANGUAGE__ENGLISH)

def add_op_return_to_psbt(psbt: PSBT, raw_payload_data: bytes, value: int = 0):
    if raw_payload_data:
        script = op_return_script(raw_payload_data)
    else:
        # A bare OP_RETURN, with no push at all. op_return_script(b"") would add an
        # empty push.
        script = Script(bytes([OPCODES.OP_RETURN]))
    output = OutputScope()
    output.script_pubkey = script
    output.value = value

    if value > 0:
        # Take the value from an existing output; otherwise the outputs would exceed the
        # inputs and the fee would go negative.
        psbt.outputs[0].value -= value

    psbt.outputs.append(output)
    return psbt.to_string()


def keep_only_last_output(psbt: PSBT) -> PSBT:
    """
        Reduces the outputs to just the last one. The other outputs' value is added to
        that remaining output, so the fee stays what the base psbt paid; dropping it
        instead would turn several BTC into fee and trip the high fee warning on screens
        that have nothing to do with fees.
    """
    output = psbt.outputs[-1]
    output.value += sum(dropped.value for dropped in psbt.outputs[:-1])
    psbt.outputs.clear()
    psbt.outputs.append(output)
    return psbt


# Prep a PSBT with a human-readable OP_RETURN
raw_payload_data = "Chancellor on the brink of third bailout for banks".encode()
psbt = keep_only_last_output(PSBT.from_base64(BASE64_MULTISIG_PSBT))
BASE64_PSBT_WITH_OP_RETURN_TEXT = add_op_return_to_psbt(psbt, raw_payload_data)

# Prep a PSBT with a (repeatably) random 80-byte OP_RETURN
random.seed(6102)
BASE64_PSBT_WITH_OP_RETURN_RAW_BYTES = add_op_return_to_psbt(PSBT.from_base64(BASE64_MULTISIG_PSBT), random.randbytes(80))

# Too long for one screen, so it is cut and says how much wasn't shown. Bitcoin Core v30
# allows up to 100,000 bytes by default, so sizes like this are now ordinary.
BASE64_PSBT_WITH_OP_RETURN_TRUNCATED = add_op_return_to_psbt(PSBT.from_base64(BASE64_MULTISIG_PSBT), b" ".join([raw_payload_data] * 80))

# A bare OP_RETURN: an output that exists and pushes nothing
BASE64_PSBT_WITH_OP_RETURN_EMPTY = add_op_return_to_psbt(PSBT.from_base64(BASE64_MULTISIG_PSBT), b"")

# Three OP_RETURN outputs where only the second burns sats
psbt = keep_only_last_output(PSBT.from_base64(BASE64_MULTISIG_PSBT))
add_op_return_to_psbt(psbt, "Hello, world".encode())
add_op_return_to_psbt(psbt, raw_payload_data, value=50_000)
BASE64_PSBT_WITH_ONE_BURNING_OP_RETURN = add_op_return_to_psbt(psbt, random.randbytes(32))

mnemonic_12 = "forum undo fragile fade shy sign arrest garment culture tube off merit".split()
mnemonic_24 = "attack pizza motion avocado network gather crop fresh patrol unusual wild holiday candy pony ranch winter theme error hybrid van cereal salon goddess expire".split()
seed_12 = Seed(mnemonic=mnemonic_12, passphrase="cap*BRACKET3stove", wordlist_language_code=SettingsConstants.WORDLIST_LANGUAGE__ENGLISH)
seed_24 = Seed(mnemonic=mnemonic_24, passphrase="some-PASS*phrase9", wordlist_language_code=SettingsConstants.WORDLIST_LANGUAGE__ENGLISH)
seed_24_w_passphrase = Seed(mnemonic=mnemonic_24, passphrase="some-PASS*phrase9", wordlist_language_code=SettingsConstants.WORDLIST_LANGUAGE__ENGLISH)

MULTISIG_WALLET_DESCRIPTOR = """wsh(sortedmulti(1,[22bde1a9/48h/1h/0h/2h]tpubDFfsBrmpj226ZYiRszYi2qK6iGvh2vkkghfGB2YiRUVY4rqqedHCFEgw12FwDkm7rUoVtq9wLTKc6BN2sxswvQeQgp7m8st4FP8WtP8go76/{0,1}/*,[73c5da0a/48h/1h/0h/2h]tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ/{0,1}/*))#3jhtf6yx"""

# A coordinator that includes PSBT_GLOBAL_XPUB, which is what lets PSBTParser tie the
# multisig change's cosigner keys to the inputs' wallet. Without them the change stays
# a payment until a descriptor identifies it (see PSBTIdentifyChangeView).
def add_global_xpubs(base64_psbt: str, descriptor_str: str) -> str:
    from embit.psbt import DerivationPath
    psbt = PSBT.from_base64(base64_psbt)
    for key in embit.descriptor.Descriptor.from_string(descriptor_str).keys:
        psbt.xpubs[key.key] = DerivationPath(key.origin.fingerprint, key.origin.derivation)
    return psbt.to_string()

BASE64_MULTISIG_PSBT_WITH_XPUBS = add_global_xpubs(BASE64_MULTISIG_PSBT, MULTISIG_WALLET_DESCRIPTOR)
# Upstream's name for the same psbt
BASE64_MULTISIG_PSBT_WITH_GLOBAL_XPUBS = BASE64_MULTISIG_PSBT_WITH_XPUBS

# Grab the most recent release version info for the "release build" splash screenshots.
(latest_release_version_name, latest_release_version_timestamp) = VersionUtils._fetch_latest_seedsigner_release_tag()
if not latest_release_version_name or not latest_release_version_timestamp:
    # The fetch can fail (offline, or the unauthenticated GitHub API rate-limit that
    # shared CI runners regularly hit). Substitute a placeholder so the "release build"
    # screenshots still render, rather than feeding None into the Version mock (which
    # would otherwise crash both the splash screen and the Version settings screen on
    # None slicing / len()).
    print("Could not fetch latest release version from GitHub; using a placeholder")
    latest_release_version_name = latest_release_version_name or "version_not_available"
    latest_release_version_timestamp = latest_release_version_timestamp or datetime(1970, 1, 1)


# Wrap QRDisplayScreen's `render_brightness_tip` in a simple View + Screen so we
# can call it outside of its child thread and generate a screenshot.
class SeedExportXpubQR_ScreenBrightnessView(seed_views.SeedExportXpubQRDisplayView):
    @dataclass
    class QRDisplayScreenBrightnessTipScreen(BaseScreen):
        qr_encoder: BaseQrEncoder = None

        def _render(self):
            from seedsigner.gui.screens.screen import QRDisplayScreen
            image = self.qr_encoder.part_to_image(self.qr_encoder.cur_part(), 240, 240, border=2, background_color="white")
            QRDisplayScreen.QRDisplayThread.render_brightness_tip(None, image)
            self.renderer.show_image(image)

    def run(self):
        self.run_screen(
            SeedExportXpubQR_ScreenBrightnessView.QRDisplayScreenBrightnessTipScreen,
            qr_encoder=self.qr_encoder,  # initialized by SeedExportXpubQRDisplayView
        )



def generate_screenshots(locale):
    """
        The `Renderer` class is mocked so that calls in the normal code are ignored
        (necessary to avoid having it trying to wire up hardware dependencies).

        When the `Renderer` instance is needed, we patch in our own test-only
        `ScreenshotRenderer`.
    """
    # Prep the ScreenshotRenderer that will be patched over the normal Renderer.
    # SEEDSIGNER_SCREENSHOT_ROOT lets the fork's documentation generator write the
    # curated images straight into docs/ without touching the upstream screenshot
    # submodule; unset it keeps the historical behaviour.
    screenshot_root = os.environ.get(
        "SEEDSIGNER_SCREENSHOT_ROOT",
        os.path.join(os.getcwd(), "seedsigner-screenshots"),
    )
    ScreenshotRenderer.configure_instance()
    screenshot_renderer: ScreenshotRenderer = ScreenshotRenderer.get_instance()

    # Replace the core `Singleton` calls so that only our ScreenshotRenderer is used.
    Renderer.configure_instance = Mock()
    Renderer.get_instance = Mock(return_value=screenshot_renderer)


    def setup_screenshots(locale: str) -> dict[str, list[ScreenshotConfig]]:
        """ Set up some test data that we'll need in the `Controller` for certain Views """
        # Must reset the Controller so each locale gets a fresh start
        Controller.reset_instance()
        controller = Controller.get_instance()

        controller.settings.set_value(SettingsConstants.SETTING__SIG_TYPES, [attr for attr, name in SettingsConstants.ALL_SIG_TYPES])
        controller.settings.set_value(SettingsConstants.SETTING__SCRIPT_TYPES, [attr for attr, name in SettingsConstants.ALL_SCRIPT_TYPES])

        # The fork's smartcard menus only appear when their feature toggles are on.
        for setting in (
            SettingsConstants.SETTING__SMARTCARD_SUPPORT,
            SettingsConstants.SETTING__SATOCHIP_SUPPORT,
            SettingsConstants.SETTING__KEYCARD_SUPPORT,
            SettingsConstants.SETTING__SPECTER_DIY_SUPPORT,
            SettingsConstants.SETTING__SLIP39_SEEDS,
        ):
            controller.settings.set_value(setting, SettingsConstants.OPTION__ENABLED)

        controller.storage.seeds.append(seed_12)
        controller.storage.seeds.append(seed_12b)
        controller.storage.seeds.append(seed_24)
        controller.storage.set_pending_seed(seed_24_w_passphrase)

        # Add a SLIP-39 seed for share regeneration screenshots
        slip_secret = bytes.fromhex("11" * 16)
        slip_shares = shamir_mnemonic.generate_mnemonics(
            1, [(2, 3)], slip_secret, extendable=True
        )[0]
        slip39_seed = Slip39Seed(mnemonics=[slip_shares[0], slip_shares[1]])
        controller.storage.seeds.append(slip39_seed)

        # Pending mnemonic for ToolsCalcFinalWordShowFinalWordView
        controller.storage.init_pending_mnemonic(num_words=12)
        for i, word in enumerate(mnemonic_12[:11]):
            controller.storage.update_pending_mnemonic(word=word, index=i)
        controller.storage.update_pending_mnemonic(word="satoshi", index=11)  # random last word; not supposed to be a valid checksum (yet)

        # Load a PSBT into memory
        decoder = DecodeQR()
        decoder.add_data(BASE64_MULTISIG_PSBT)
        controller.psbt = decoder.get_psbt()
        controller.psbt_seed = seed_12b

        # Message signing data
        derivation_path = "m/84h/0h/0h/0/0"
        controller.sign_message_data = {
            "seed": seed_12,
            "derivation_path": derivation_path,
            "message": "I attest that I control this bitcoin address blah blah blah",
            "addr_format": embit_utils.parse_derivation_path(derivation_path)
        }

        # so we get a choice for transcribe seed qr format
        controller.settings.set_value(
            attr_name=SettingsConstants.SETTING__COMPACT_SEEDQR,
            value=SettingsConstants.OPTION__ENABLED
        )

        # Automatically populate all Settings options Views
        settings_views_list = []
        def add_settings_entries(visibility = SettingsConstants.VISIBILITY__GENERAL):
            for settings_entry in SettingsDefinition.settings_entries:
                if settings_entry.visibility != visibility:
                    continue

                if settings_entry.attr_name == SettingsConstants.SETTING__LOCALE:
                    # Locale selection has its own dedicated View
                    settings_views_list.append(ScreenshotConfig(settings_views.LocaleSelectionView))
                elif settings_entry.selection_options is not None:
                    # Only render selection-based Views; free-entry settings have no options
                    settings_views_list.append(
                        ScreenshotConfig(
                            settings_views.SettingsEntryUpdateSelectionView,
                            dict(attr_name=settings_entry.attr_name),
                            screenshot_name=f"SettingsEntryUpdateSelectionView_{settings_entry.attr_name}"
                        )
                    )

        # Add the top level "General" settings menu and entries
        settings_views_list.append(ScreenshotConfig(settings_views.SettingsMenuView))

        # Scroll the general settings to the bottom
        settings_views_list.append(ScreenshotConfig(settings_views.SettingsMenuView, dict(selected_button_option=settings_views.SettingsMenuView.VERSION), screenshot_name="SettingsMenuView_2"))
        add_settings_entries(SettingsConstants.VISIBILITY__GENERAL)

        # Add the "Advanced" menu...
        settings_views_list.append(
            ScreenshotConfig(
                settings_views.SettingsMenuView,
                dict(
                    visibility=SettingsConstants.VISIBILITY__ADVANCED,
                ),
                screenshot_name="SettingsMenuView__Advanced"
            )
        )

        # ...and Advanced entries
        add_settings_entries(SettingsConstants.VISIBILITY__ADVANCED)

        # The "PSBT Safety" submenu and its entries
        settings_views_list.append(
            ScreenshotConfig(
                settings_views.SettingsMenuView,
                dict(visibility=SettingsConstants.VISIBILITY__PSBT_SAFETY),
                screenshot_name="SettingsMenuView__PSBTSafety"
            )
        )
        add_settings_entries(SettingsConstants.VISIBILITY__PSBT_SAFETY)

        # Render the nested "Advanced" -> "Hardware" submenu
        settings_views_list.append(
            ScreenshotConfig(
                settings_views.SettingsMenuView,
                dict(visibility=SettingsConstants.VISIBILITY__HARDWARE),
                screenshot_name="SettingsMenuView__Hardware"
            )
        )
        add_settings_entries(SettingsConstants.VISIBILITY__HARDWARE)

        settingsqr_data_persistent = f"settings::v1 name=English_noob_mode persistent=E xpub_qr=urca,sta denom=thr network=M qr_density=M sigs=ss scripts=nat xpub_details=E passphrase=E camera=0 compact_seedqr=E bip85=D priv_warn=E dire_warn=E partners=E locale={locale}"
        settingsqr_data_not_persistent = f"settings::v1 name=Mode_Ephemeral persistent=D xpub_qr=urca,sta denom=thr network=M qr_density=M sigs=ss scripts=nat xpub_details=E passphrase=E camera=0 compact_seedqr=E bip85=D priv_warn=E dire_warn=E partners=E locale={locale}"

        # Set up mocks to provide whatever temporary data/state a particular screenshot
        # might need.
        @contextmanager
        def mock_load_psbt(base64_psbt: str, seed: Seed = seed_12b):
            """
            Reusable utility for other context managers to mock loading a PSBT into the
            Controller.
            """
            decoder = DecodeQR()
            decoder.add_data(base64_psbt)
            with patch.object(controller, 'psbt', decoder.get_psbt()):
                with patch.object(controller, 'psbt_seed', seed):
                    with patch.object(controller, 'psbt_parser', PSBTParser(p=controller.psbt, seed=seed, multisig_descriptor=controller.multisig_wallet_descriptor)):
                        yield


        @contextmanager
        def mock_single_sig_psbt_loaded():
            with mock_load_psbt(BASE64_SINGLE_SIG_PSBT):
                yield


        @contextmanager
        def mock_single_sig_psbt_with_distant_change_loaded():
            with mock_single_sig_psbt_loaded():
                # Show the change at a large address index, flagged as beyond the window.
                # The view re-derives the address from the path and shows a verification
                # failure if they differ, so the address moves with the path.
                from embit import script as embit_script
                from embit.networks import NETWORKS
                change_output = controller.psbt_parser.change_data[0]
                change_path = change_output["verified_derivation_path"][:-1] + [20000]
                change_output["verified_derivation_path"] = change_path
                network = controller.settings.get_value(SettingsConstants.SETTING__NETWORK)
                change_output["address"] = embit_script.p2wpkh(
                    seed_12b.get_root().derive(change_path).key
                ).address(network=NETWORKS[SettingsConstants.map_network_to_embit(network)])
                change_output["address_index_beyond_window"] = True
                yield


        @contextmanager
        def mock_multisig_psbt_loaded():
            with mock_load_psbt(BASE64_MULTISIG_PSBT_WITH_XPUBS):
                yield


        @contextmanager
        def mock_multisig_psbt_without_xpubs_loaded():
            with mock_load_psbt(BASE64_MULTISIG_PSBT):
                yield


        @contextmanager
        def mock_multisig_psbt_with_global_xpubs_loaded():
            with mock_load_psbt(BASE64_MULTISIG_PSBT_WITH_GLOBAL_XPUBS):
                yield


        @contextmanager
        def mock_multisig_wallet_descriptor_loaded():
            with patch.object(controller, 'multisig_wallet_descriptor', embit.descriptor.Descriptor.from_string(MULTISIG_WALLET_DESCRIPTOR)):
                yield


        @contextmanager
        def mock_multisig_psbt_and_descriptor_loaded():
            # Descriptor first: the parser is built with whatever descriptor is loaded.
            with mock_multisig_wallet_descriptor_loaded():
                with mock_multisig_psbt_loaded():
                    yield


        @contextmanager
        def mock_multisig_psbt_without_xpubs_and_descriptor_loaded():
            with mock_multisig_wallet_descriptor_loaded():
                with mock_multisig_psbt_without_xpubs_loaded():
                    yield


        @contextmanager
        def mock_address_verification_data_loaded():
            fake_addr_verification_data = dict(
                # These are all totally fake data
                address="bc1q6p00wazu4nnqac29fvky6vhjnnhku5u2g9njss62rvy7e0yuperq86f5ek",
                network=SettingsConstants.MAINNET,
                sig_type=SettingsConstants.SINGLE_SIG,
                script_type=SettingsConstants.NATIVE_SEGWIT,
                derivation_path = "m/84h/0h/0h",
                verified_index=5,
                verified_index_is_change=False
            )
            with patch.object(controller, 'unverified_address', fake_addr_verification_data):
                yield


        @contextmanager
        def mock_multisig_key_paths_psbt_loaded(vector_name: str):
            """A multisig psbt whose cosigners' paths differ (issue #477); see PSBTMultisigKeyPathsView."""
            import multisig_key_path_vectors as vectors
            vector = getattr(vectors, vector_name)()
            psbt = vector.build()
            with patch.object(controller, 'psbt', psbt):
                with patch.object(controller, 'psbt_seed', vectors.OUR_SEED):
                    with patch.object(controller, 'multisig_wallet_descriptor', None):
                        with patch.object(controller, 'psbt_parser', PSBTParser(p=psbt, seed=vectors.OUR_SEED, network=SettingsConstants.TESTNET)):
                            yield


        @contextmanager
        def mock_multisig_mixed_accounts_psbt_loaded():
            with mock_multisig_key_paths_psbt_loaded("provider_wallet"):
                yield


        @contextmanager
        def mock_multisig_nonstandard_paths_psbt_loaded():
            with mock_multisig_key_paths_psbt_loaded("nonstandard_wallet"):
                yield


        @contextmanager
        def mock_multisig_mixed_accounts_address_verified():
            import multisig_key_path_vectors as vectors
            fake_addr_verification_data = dict(
                address="tb1qw5tcpws5thg29zdg30wvl7pyz9j33heredn5aqgx2scn2g8twndsejnflz",
                network=SettingsConstants.TESTNET,
                sig_type=SettingsConstants.MULTISIG,
                script_type=SettingsConstants.NATIVE_SEGWIT,
                derivation_path="m/48'/1'/0'/2'",
                verified_index=1,
                verified_index_is_change=False
            )
            with patch.object(controller, 'unverified_address', fake_addr_verification_data):
                with patch.object(controller, 'multisig_wallet_descriptor', vectors.provider_wallet().descriptor()):
                    yield


        @contextmanager
        def mock_multisig_three_paths_address_verified():
            import multisig_key_path_vectors as vectors
            descriptor = vectors.MultisigVector(cosigners=[
                vectors.Cosigner(vectors.OUR_SEED, "m/48h/1h/0h/2h"),
                vectors.Cosigner(vectors.COSIGNER_SEED, "m/48h/1h/1h/2h"),
                vectors.Cosigner(vectors.PROVIDER_SEED, vectors.PROVIDER_ACCOUNT),
            ]).descriptor()
            with mock_multisig_mixed_accounts_address_verified():
                with patch.object(controller, 'multisig_wallet_descriptor', descriptor):
                    yield


        @contextmanager
        def mock_controller_psbt_seed_empty():
            # Have to ensure this is cleared out in order to get the seed selection screen
            with patch.object(controller, 'psbt_seed', None):
                yield


        @contextmanager
        def mock_psbt_with_op_return_loaded():
            with mock_load_psbt(BASE64_PSBT_WITH_OP_RETURN_TEXT):
                yield


        @contextmanager
        def mock_psbt_with_risk_warnings_loaded():
            """
            PSBTRiskWarningView renders whatever PSBTParser flagged, so the
            interesting screenshot is the crowded one: several advisories at once,
            longest text first.
            """
            with mock_load_psbt(BASE64_SINGLE_SIG_PSBT):
                controller.psbt_parser.risk_warnings = {
                    RiskWarning.HIGH_FEE,
                    RiskWarning.DUST_OUTPUT,
                    RiskWarning.FUTURE_LOCKTIME,
                }
                yield


        @contextmanager
        def mock_psbt_vector_loaded(name: str, network: str = SettingsConstants.MAINNET):
            """A psbt_faker vector; see tests/psbt_suite_util.py."""
            import psbt_suite_util
            psbt = psbt_suite_util.load_psbt(name)
            seed = psbt_suite_util.suite_seed()
            with patch.object(controller, 'psbt', psbt):
                with patch.object(controller, 'psbt_seed', seed):
                    with patch.object(controller, 'multisig_wallet_descriptor', None):
                        with patch.object(controller, 'psbt_parser', PSBTParser(p=psbt, seed=seed, network=network)):
                            yield


        @contextmanager
        def mock_psbt_with_unusual_change_path_loaded():
            with mock_psbt_vector_loaded("TX-33.dust_licenses_odd_change_path"):
                yield


        @contextmanager
        def mock_psbt_with_testnet_keys_loaded():
            with mock_psbt_vector_loaded("TX-14.wrong_network_keys"):
                yield


        @contextmanager
        def mock_psbt_with_mainnet_keys_loaded():
            with mock_psbt_vector_loaded("NORMAL-1_p2wpkh", network=SettingsConstants.TESTNET):
                yield


        @contextmanager
        def mock_psbt_with_unverified_taproot_output_loaded():
            with mock_psbt_vector_loaded("TX-09.taptree_attacker_leaf"):
                yield


        @contextmanager
        def mock_psbt_with_op_return_raw_bytes_loaded():
            with mock_load_psbt(BASE64_PSBT_WITH_OP_RETURN_RAW_BYTES):
                yield

        @contextmanager
        def mock_slip39_share_entry():
            controller.storage.init_pending_slip39_share(num_words=20)
            try:
                yield
            finally:
                controller.storage.discard_pending_slip39_shares()

        @contextmanager
        def mock_slip39_more_shares():
            controller.storage.discard_pending_slip39_shares()
            shares = shamir_mnemonic.generate_mnemonics(
                1, [(2, 3)], bytes.fromhex("11" * 16), extendable=True
            )[0]
            controller.storage.init_pending_slip39_share(num_words=len(shares[0].split()))
            for i, w in enumerate(shares[0].split()):
                controller.storage.update_pending_slip39_share(w, i)
            controller.storage.finalize_current_slip39_share()
            try:
                yield
            finally:
                controller.storage.discard_pending_slip39_shares()


        @contextmanager
        def mock_psbt_with_one_burning_op_return_loaded():
            # The fork refuses a burn unless the user opts in (SETTING__OP_RETURN_BURN)
            with patch.object(PSBTParser, "_configured_allow_op_return_burn", staticmethod(lambda: True)):
                with mock_load_psbt(BASE64_PSBT_WITH_ONE_BURNING_OP_RETURN):
                    yield


        @contextmanager
        def mock_version_to_most_recent_release():
            # Patch the Version get_* calls to the most recent release
            with patch.multiple(Version,
                get_version_name=Mock(return_value=latest_release_version_name),
                get_version_fork=Mock(return_value="SeedSigner"),
                get_version_timestamp=Mock(return_value=latest_release_version_timestamp),
                get_short_commit_hash=Mock(return_value="abcd1234")  # dummy value should be ignored
            ):
                # Also have to mock us into SeedSigner OS
                with patch("seedsigner.models.settings.Settings.HOSTNAME", Settings.SEEDSIGNER_OS):
                    yield


        # --- Luckfox Build Tools -------------------------------------------------
        # A card holding a release folder. Only the file names matter to the picker
        # and the confirmation screen, so empty placeholders are enough. Created once
        # so its path can be baked into the ConfirmView's view_kwargs.
        import tempfile
        resign_card = pathlib.Path(tempfile.mkdtemp(prefix="ss-screenshot-card-"))
        resign_release = resign_card / "seedsigner-luckfox-pico-max-nand-files"
        resign_release.mkdir()
        for name in ("idblock.img", "download.bin", "uboot.img", "boot.img",
                     "rootfs.img", "rootfs.img.size"):
            (resign_release / name).write_bytes(b"")

        @contextmanager
        def mock_microsd_with_release(inserted: bool = True):
            microsd = Mock(is_inserted=inserted)
            with patch.object(MicroSD, "get_instance", Mock(return_value=microsd)),                  patch.object(MicroSD, "get_microsd_dir", staticmethod(lambda: resign_card)):
                yield

        @contextmanager
        def mock_microsd_absent():
            with mock_microsd_with_release(inserted=False):
                yield

        @contextmanager
        def mock_luckfox_build_tools_enabled():
            # Both gates open: the setting (default off) and the OS-provided tools
            # (absent on a desktop / CI). Restore the setting afterwards so no other
            # screenshot sees the extra menu entry.
            attr = SettingsConstants.SETTING__LUCKFOX_BUILD_TOOLS
            previous = controller.settings.get_value(attr)
            controller.settings.set_value(attr, SettingsConstants.OPTION__ENABLED)
            try:
                with patch.object(secure_boot_tools, "is_available", Mock(return_value=True)):
                    yield
            finally:
                controller.settings.set_value(attr, previous)

        from seedsigner.helpers import resign_release as rr_helper
        resign_flow = dict(action=resign_views.ACTION__RESIGN, seed_num=0, rsa_index=0, ed_index=0)
        release_dir = str(resign_release)

        @contextmanager
        def mock_release_helpers(force_state=False, provision=None):
            """The few helper calls a screen needs, answered without the OS tools."""
            inspect = dict(folder=release_dir, rootfs=os.path.join(release_dir, "rootfs.img"),
                           files=["idblock.img", "download.bin", "uboot.img", "boot.img"],
                           rootfs_in_boot=True, current_rsa_modulus=None, update_img=True)
            chk = provision or dict(
                problems=[], fixable=[], overwrite=False, in_place=False,
                files=["sd_update.txt", "env.img", "idblock.img", "uboot.img", "boot.img",
                       "oem.img", "userdata.img", "rootfs.img"],
                bytes=112 << 20, identity=dict(model="Luckfox Pico Pro Max"), warnings=[])
            with mock_microsd_with_release(), \
                 patch.object(rr_helper, "inspect_release", Mock(return_value=inspect)), \
                 patch.object(rr_helper, "force_rootfs_state", Mock(return_value=force_state)), \
                 patch.object(rr_helper, "provision_check", Mock(return_value=chk)):
                yield

        # Key files a user might bring on the card for Resign Release.
        (resign_card / "keys").mkdir(exist_ok=True)
        for name in ("release-rsa.pem", "rootfs-minisign.key"):
            (resign_card / "keys" / name).write_bytes(b"placeholder")

        @contextmanager
        def mock_seedkeeper_with_keys():
            from seedsigner.helpers import seedkeeper_utils
            card = Mock()
            card.seedkeeper_list_secret_headers.return_value = [
                dict(id=1, type=0xC0, label="release-rsa"),
                dict(id=2, type=0xC0, label="rootfs-ed25519"),
                dict(id=3, type=0xC0, label="notes"),
            ]
            card.card_get_status.return_value = (b"", 0x90, 0x00, dict(protocol_minor_version=2))
            with patch.object(seedkeeper_utils, "init_satochip", Mock(return_value=card)):
                yield

        @contextmanager
        def mock_force_on():
            with mock_release_helpers(force_state=True):
                yield

        @contextmanager
        def mock_provision_warnings():
            with mock_release_helpers(provision=dict(
                    problems=[], fixable=["boot.img: the script writes 0x313200 of 0x374400 bytes"],
                    overwrite=True, in_place=False, files=["sd_update.txt"], bytes=1 << 20,
                    identity=dict(model="Luckfox Pico Pro Max"),
                    warnings=["Signed with the PUBLISHED dev keys: anyone could "
                              "have signed it."])):
                yield

        sample_check_text = "\n".join([
            "VALID: every signature checks out.", "",
            "Hardware", "Luckfox Pico Pro Max", "Medium: nand", "Rootfs: ubifs (writable)",
            "Serial console: off", "DDR blob: 1.15", "",
            "Signatures", "idblock.img: OK", "download.bin: OK", "uboot.img: OK",
            "boot.img: OK", "uboot.img key: OK", "rootfs.img: OK", "",
            "Keys", "Boot key:", "3f0a26d1c9e8b4f2", "",
            "Rootfs key:", "FB935B80871B6C36", "PUBLISHED DEV KEY", "",
            "Forced rootfs check: off", "", "eFuse burn armed: no"])
        sample_resign_text = "\n".join([
            "Done:",
            "- idblock.img: key re-embedded, header re-signed",
            "- download.bin: key re-embedded, header re-signed",
            "- uboot.img: key re-embedded (1), re-signed",
            "- rootfs.img: signed with key 2251599AA9CD5177 (the signature is stored in boot.img)",
            "- boot.img: re-signed",
            "- sd_update.txt: write lengths corrected for boot.img", "",
            "Verified afterwards: idblock.img, download.bin, uboot.img, boot.img, rootfs.img"])

        screenshot_sections = {
            "Main Menu Views": [
                ScreenshotConfig(OpeningSplashView, dict(force_partner_logos=True), mock_context_manager=mock_version_to_most_recent_release),
                ScreenshotConfig(OpeningSplashView, dict(force_partner_logos=False), screenshot_name="OpeningSplashView_no_partner_logos", mock_context_manager=mock_version_to_most_recent_release),
                ScreenshotConfig(OpeningSplashView, dict(force_partner_logos=True),  screenshot_name="OpeningSplashView_current_git_state"),
                ScreenshotConfig(MainMenuView),
                ScreenshotConfig(MainMenuView, screenshot_name='MainMenuView_SDCardStateChangeToast_removed',  toast_thread=SDCardStateChangeToastManagerThread(action=MicroSD.ACTION__REMOVED, activation_delay=0, duration=0)),
                ScreenshotConfig(MainMenuView, screenshot_name='MainMenuView_SDCardStateChangeToast_inserted', toast_thread=SDCardStateChangeToastManagerThread(action=MicroSD.ACTION__INSERTED, activation_delay=0, duration=0)),
                ScreenshotConfig(MainMenuView, screenshot_name='MainMenuView_RemoveSDCardToast',               toast_thread=RemoveSDCardToastManagerThread(activation_delay=0, duration=0)),
                ScreenshotConfig(RemoveMicroSDWarningView),
                ScreenshotConfig(MainMenuView, screenshot_name='MainMenuView_DefaultToast',                    toast_thread=DefaultToast("This is a default text toast!", activation_delay=0, duration=0)),
                ScreenshotConfig(MainMenuView, screenshot_name='MainMenuView_InfoToast',                       toast_thread=InfoToast("This is an info toast!", activation_delay=0, duration=0)),
                ScreenshotConfig(MainMenuView, screenshot_name='MainMenuView_SuccessToast',                    toast_thread=SuccessToast("This is a success toast!", activation_delay=0, duration=0)),
                ScreenshotConfig(MainMenuView, screenshot_name='MainMenuView_WarningToast',                    toast_thread=WarningToast("This is a warning toast!", activation_delay=0, duration=0)),
                ScreenshotConfig(MainMenuView, screenshot_name='MainMenuView_DireWarningToast',                toast_thread=DireWarningToast("This is a dire warning toast!", activation_delay=0, duration=0)),
                ScreenshotConfig(MainMenuView, screenshot_name='MainMenuView_ErrorToast',                      toast_thread=ErrorToast("This is an error toast!", activation_delay=0, duration=0)),
                ScreenshotConfig(PowerOptionsView),
                ScreenshotConfig(RestartView),
                ScreenshotConfig(PowerOffView),
            ],
            "Seed Views": [
                ScreenshotConfig(seed_views.SeedsMenuView),
                ScreenshotConfig(seed_views.LoadSeedView),
                ScreenshotConfig(seed_views.SeedMnemonicEntryView),
                ScreenshotConfig(seed_views.SeedMnemonicInvalidView),
                ScreenshotConfig(seed_views.SeedFinalizeView),
                ScreenshotConfig(seed_views.SeedAddPassphraseView, screenshot_name="SeedAddPassphraseView_lowercase"),
                ScreenshotConfig(seed_views.SeedAddPassphraseView, dict(initial_keyboard=SeedAddPassphraseScreen.KEYBOARD__UPPERCASE_BUTTON_TEXT), screenshot_name="SeedAddPassphraseView_uppercase"),
                ScreenshotConfig(seed_views.SeedAddPassphraseView, dict(initial_keyboard=SeedAddPassphraseScreen.KEYBOARD__DIGITS_BUTTON_TEXT),    screenshot_name="SeedAddPassphraseView_digits"),
                ScreenshotConfig(seed_views.SeedAddPassphraseView, dict(initial_keyboard=SeedAddPassphraseScreen.KEYBOARD__SYMBOLS_1_BUTTON_TEXT), screenshot_name="SeedAddPassphraseView_symbols_1"),
                ScreenshotConfig(seed_views.SeedAddPassphraseView, dict(initial_keyboard=SeedAddPassphraseScreen.KEYBOARD__SYMBOLS_2_BUTTON_TEXT), screenshot_name="SeedAddPassphraseView_symbols_2"),
                ScreenshotConfig(seed_views.SeedAddPassphraseExitDialogView),
                ScreenshotConfig(seed_views.SeedReviewPassphraseView),
                
                ScreenshotConfig(seed_views.SeedOptionsView, dict(seed=seed_12)),
                ScreenshotConfig(seed_views.SeedBackupView,  dict(seed=seed_12)),
                ScreenshotConfig(seed_views.SeedExportXpubSigTypeView,          dict(seed=seed_12)),
                ScreenshotConfig(seed_views.SeedExportXpubScriptTypeView,       dict(seed=seed_12, sig_type="msig")),
                ScreenshotConfig(seed_views.SeedExportXpubCustomDerivationView, dict(seed=seed_12, sig_type="ss",   script_type="")),
                ScreenshotConfig(seed_views.SeedExportXpubQRFormatView,         dict(seed=seed_12, sig_type="ss",   script_type="nat")),
                ScreenshotConfig(seed_views.SeedExportXpubWarningView,          dict(seed=seed_12, sig_type="msig", script_type="nes", xpub_qr_format="urca", custom_derivation="")),
                ScreenshotConfig(seed_views.SeedExportXpubDetailsView,          dict(seed=seed_12, sig_type="ss",   script_type="nat", xpub_qr_format="urca", custom_derivation="")),
                ScreenshotConfig(SeedExportXpubQR_ScreenBrightnessView,         dict(seed=seed_12, xpub_qr_format="urca", derivation_path="m/84'/0'/0'")),

                ScreenshotConfig(seed_views.SeedWordsWarningView, dict(seed=seed_12)),
                ScreenshotConfig(seed_views.SeedWordsView, dict(seed=seed_12)),
                ScreenshotConfig(seed_views.SeedWordsView, dict(seed=seed_12, page_index=2), screenshot_name="SeedWordsView_2"),
                ScreenshotConfig(seed_views.SeedBIP85SelectNumWordsView,     dict(seed=seed_12)),
                ScreenshotConfig(seed_views.SeedBIP85SelectChildIndexView,   dict(seed=seed_12, num_words=24)),
                ScreenshotConfig(seed_views.SeedBIP85InvalidChildIndexView,  dict(seed=seed_12, num_words=12)), 
                ScreenshotConfig(seed_views.SeedWordsBackupTestPromptView,   dict(seed=seed_12)),
                ScreenshotConfig(seed_views.SeedWordsBackupTestView,         dict(seed=seed_12, rand_seed=6102)),
                ScreenshotConfig(seed_views.SeedWordsBackupTestMistakeView,  dict(seed=seed_12, cur_index=7, wrong_word="satoshi")),
                ScreenshotConfig(seed_views.SeedWordsBackupTestSuccessView,  dict(seed=seed_12)),
                ScreenshotConfig(seed_views.SeedTranscribeSeedQRFormatView,  dict(seed=seed_12)),
                ScreenshotConfig(seed_views.SeedTranscribeSeedQRWarningView, dict(seed=seed_12)),
                ScreenshotConfig(seed_views.SeedTranscribeSeedQRWholeQRView,  dict(seed=seed_12, seedqr_format=QRType.SEED__COMPACTSEEDQR, num_modules=21), screenshot_name="SeedTranscribeSeedQRWholeQRView_12_Compact"),
                ScreenshotConfig(seed_views.SeedTranscribeSeedQRWholeQRView,  dict(seed=seed_12, seedqr_format=QRType.SEED__SEEDQR, num_modules=25),        screenshot_name="SeedTranscribeSeedQRWholeQRView_12_Standard"),
                ScreenshotConfig(seed_views.SeedTranscribeSeedQRWholeQRView,  dict(seed=seed_24, seedqr_format=QRType.SEED__COMPACTSEEDQR, num_modules=25), screenshot_name="SeedTranscribeSeedQRWholeQRView_24_Compact"),
                ScreenshotConfig(seed_views.SeedTranscribeSeedQRWholeQRView,  dict(seed=seed_24, seedqr_format=QRType.SEED__SEEDQR, num_modules=29),        screenshot_name="SeedTranscribeSeedQRWholeQRView_24_Standard"),
                ScreenshotConfig(seed_views.SeedTranscribeSeedQRZoomedInView, dict(seed=seed_12, seedqr_format=QRType.SEED__COMPACTSEEDQR, initial_zone_x=1, initial_zone_y=1), screenshot_name="SeedTranscribeSeedQRZoomedInView_12_Compact"),
                ScreenshotConfig(seed_views.SeedTranscribeSeedQRZoomedInView, dict(seed=seed_12, seedqr_format=QRType.SEED__SEEDQR, initial_zone_x=2, initial_zone_y=2),        screenshot_name="SeedTranscribeSeedQRZoomedInView_12_Standard"),

                ScreenshotConfig(seed_views.SeedTranscribeSeedQRConfirmQRPromptView, dict(seed=seed_12)),
                ScreenshotConfig(seed_views.SeedTranscribeSeedQRConfirmWrongSeedView),
                ScreenshotConfig(seed_views.SeedTranscribeSeedQRConfirmInvalidQRView),
                ScreenshotConfig(seed_views.SeedTranscribeSeedQRConfirmSuccessView, dict(seed=seed_12)),

                # Screenshot can't render live preview screens
                # ScreenshotConfig(seed_views.SeedTranscribeSeedQRConfirmScanView, dict(seed=seed_12)),

                ScreenshotConfig(seed_views.SeedSelectSeedView, dict(flow=Controller.FLOW__VERIFY_SINGLESIG_ADDR), screenshot_name="SeedSelectSeedView_address_verification"),
                ScreenshotConfig(seed_views.AddressVerificationSigTypeView),
                ScreenshotConfig(seed_views.SeedAddressVerificationView, dict(seed=seed_12), mock_context_manager=mock_address_verification_data_loaded),
                ScreenshotConfig(seed_views.SeedAddressVerificationSuccessView, dict(seed=seed_12), mock_context_manager=mock_address_verification_data_loaded),
                ScreenshotConfig(seed_views.SeedAddressVerificationSuccessView, dict(seed=None), screenshot_name="SeedAddressVerificationSuccessView_multisig_mixed_accounts", mock_context_manager=mock_multisig_mixed_accounts_address_verified),
                ScreenshotConfig(seed_views.SeedAddressVerificationSuccessView, dict(seed=None), screenshot_name="SeedAddressVerificationSuccessView_multisig_three_paths", mock_context_manager=mock_multisig_three_paths_address_verified),

                ScreenshotConfig(seed_views.LoadMultisigWalletDescriptorView),
                ScreenshotConfig(seed_views.MultisigWalletDescriptorView, mock_context_manager=mock_multisig_wallet_descriptor_loaded),
                ScreenshotConfig(seed_views.UnsupportedMultisigDescriptorView),
                ScreenshotConfig(seed_views.SeedDiscardView, dict(seed=seed_12)),

                ScreenshotConfig(seed_views.SeedSelectSeedView, dict(flow=Controller.FLOW__SIGN_MESSAGE), screenshot_name="SeedSelectSeedView_sign_message"),
                ScreenshotConfig(seed_views.SeedSignMessageConfirmMessageView),
                ScreenshotConfig(seed_views.SeedSignMessageConfirmAddressView),

                ScreenshotConfig(seed_views.SeedSlip39MnemonicStartView),
                ScreenshotConfig(seed_views.SeedSlip39ShareEntryView, mock_context_manager=mock_slip39_share_entry),
                ScreenshotConfig(seed_views.SeedSlip39MoreSharesView, mock_context_manager=mock_slip39_more_shares),
                ScreenshotConfig(seed_views.SeedAddPassphraseView, screenshot_name="SeedSlip39AddPassphraseView", mock_context_manager=mock_slip39_more_shares),
                ScreenshotConfig(seed_views.SeedSlip39CreateFromBytesView, dict(secret=bytes.fromhex("11" * 16))),
                ScreenshotConfig(seed_views.SeedSlip39RegenerateSharesView, dict(seed=slip39_seed)),

                ScreenshotConfig(seed_views.SeedElectrumMnemonicStartView),
            ],
            "PSBT Views": [
                ScreenshotConfig(psbt_views.PSBTSelectSeedView, mock_context_manager=mock_controller_psbt_seed_empty),
                ScreenshotConfig(psbt_views.PSBTOverviewView,   mock_context_manager=mock_multisig_psbt_loaded),
                ScreenshotConfig(psbt_views.PSBTUnsupportedScriptTypeWarningView),
                ScreenshotConfig(psbt_views.PSBTNoChangeWarningView),
                ScreenshotConfig(psbt_views.PSBTRiskWarningView, mock_context_manager=mock_psbt_with_risk_warnings_loaded),
                ScreenshotConfig(psbt_views.PSBTIdentifyChangeView, screenshot_name="PSBTIdentifyChangeView_no_descriptor", mock_context_manager=mock_multisig_psbt_without_xpubs_loaded),
                ScreenshotConfig(psbt_views.PSBTIdentifyChangeView, screenshot_name="PSBTIdentifyChangeView_descriptor_mismatch", mock_context_manager=mock_multisig_psbt_without_xpubs_and_descriptor_loaded),
                ScreenshotConfig(psbt_views.PSBTRiskWarningView, screenshot_name="PSBTRiskWarningView_unverified_taproot_output", mock_context_manager=mock_psbt_with_unverified_taproot_output_loaded),
                ScreenshotConfig(psbt_views.PSBTDireRiskWarningView, screenshot_name="PSBTDireRiskWarningView_unusual_change_path", mock_context_manager=mock_psbt_with_unusual_change_path_loaded),
                ScreenshotConfig(psbt_views.PSBTDireRiskWarningView, screenshot_name="PSBTDireRiskWarningView_testnet_keys", mock_context_manager=mock_psbt_with_testnet_keys_loaded),
                ScreenshotConfig(psbt_views.PSBTDireRiskWarningView, screenshot_name="PSBTDireRiskWarningView_mainnet_keys", mock_context_manager=mock_psbt_with_mainnet_keys_loaded),
                ScreenshotConfig(psbt_views.PSBTMultisigKeyPathsView, screenshot_name="PSBTMultisigKeyPathsView_mixed_accounts", mock_context_manager=mock_multisig_mixed_accounts_psbt_loaded),
                ScreenshotConfig(psbt_views.PSBTMultisigKeyPathsView, screenshot_name="PSBTMultisigKeyPathsView_nonstandard", mock_context_manager=mock_multisig_nonstandard_paths_psbt_loaded),
                ScreenshotConfig(psbt_views.PSBTHighFeeWarningView, dict(warning_threshold_percent=25)),
                ScreenshotConfig(psbt_views.PSBTMathView, mock_context_manager=mock_multisig_psbt_loaded),
                ScreenshotConfig(psbt_views.PSBTAddressDetailsView, dict(address_num=0), mock_context_manager=mock_multisig_psbt_loaded),

                ScreenshotConfig(psbt_views.PSBTChangeDetailsView, dict(change_address_num=0), screenshot_name="PSBTChangeDetailsView_single_sig_change_verified",        mock_context_manager=mock_single_sig_psbt_loaded),
                ScreenshotConfig(psbt_views.PSBTChangeDetailsView, dict(change_address_num=1), screenshot_name="PSBTChangeDetailsView_single_sig_self_transfer_verified", mock_context_manager=mock_single_sig_psbt_loaded),
                ScreenshotConfig(psbt_views.PSBTChangeDetailsView, dict(change_address_num=0), screenshot_name="PSBTChangeDetailsView_single_sig_change_distant_index", mock_context_manager=mock_single_sig_psbt_with_distant_change_loaded),
                ScreenshotConfig(psbt_views.PSBTChangeDetailsView, dict(change_address_num=0), screenshot_name="PSBTChangeDetailsView_single_sig_change_unusual_path", mock_context_manager=mock_psbt_with_unusual_change_path_loaded),
                ScreenshotConfig(psbt_views.PSBTChangeDetailsView, dict(change_address_num=0), screenshot_name="PSBTChangeDetailsView_multisig_undecorated", mock_context_manager=mock_multisig_psbt_with_global_xpubs_loaded),
                ScreenshotConfig(psbt_views.PSBTChangeDetailsView, dict(change_address_num=0), screenshot_name="PSBTChangeDetailsView_multisig_warning", mock_context_manager=mock_multisig_psbt_loaded),
                ScreenshotConfig(psbt_views.PSBTChangeDetailsView, dict(change_address_num=1), screenshot_name="PSBTChangeDetailsView_multisig_self_transfer_warning", mock_context_manager=mock_multisig_psbt_loaded),
                ScreenshotConfig(psbt_views.PSBTUnverifiedChangeWarningView, dict(change_address_num=0), screenshot_name="PSBTUnverifiedChangeWarningView_change",        mock_context_manager=mock_multisig_psbt_loaded),
                ScreenshotConfig(psbt_views.PSBTUnverifiedChangeWarningView, dict(change_address_num=1), screenshot_name="PSBTUnverifiedChangeWarningView_self_transfer", mock_context_manager=mock_multisig_psbt_loaded),
                ScreenshotConfig(psbt_views.PSBTChangeDetailsView, dict(change_address_num=0), screenshot_name="PSBTChangeDetailsView_multisig_verified",   mock_context_manager=mock_multisig_psbt_and_descriptor_loaded),
                ScreenshotConfig(psbt_views.PSBTOverviewView, screenshot_name="PSBTOverviewView_op_return",    mock_context_manager=mock_psbt_with_op_return_loaded),
                ScreenshotConfig(psbt_views.PSBTOpReturnView, screenshot_name="PSBTOpReturnView_text",         mock_context_manager=mock_psbt_with_op_return_loaded),
                ScreenshotConfig(psbt_views.PSBTOpReturnView, screenshot_name="PSBTOpReturnView_raw_hex_data", mock_context_manager=mock_psbt_with_op_return_raw_bytes_loaded),
                ScreenshotConfig(psbt_views.PSBTMalformedOpReturnView),
                ScreenshotConfig(psbt_views.PSBTMissingInputScriptView),
                ScreenshotConfig(psbt_views.PSBTInputScriptMismatchView),
                ScreenshotConfig(psbt_views.PSBTExtraneousInputScriptView),
                ScreenshotConfig(psbt_views.PSBTAddressVerificationFailedView, dict(is_change=True, is_multisig=False),  screenshot_name="PSBTAddressVerificationFailedView_singlesig_change"),
                ScreenshotConfig(psbt_views.PSBTAddressVerificationFailedView, dict(is_change=False, is_multisig=False), screenshot_name="PSBTAddressVerificationFailedView_singlesig_selftransfer"),
                ScreenshotConfig(psbt_views.PSBTAddressVerificationFailedView, dict(is_change=True, is_multisig=True),   screenshot_name="PSBTAddressVerificationFailedView_multisig_change"),
                ScreenshotConfig(psbt_views.PSBTAddressVerificationFailedView, dict(is_change=False, is_multisig=True),  screenshot_name="PSBTAddressVerificationFailedView_multisig_selftransfer"),
                # From the upstream merge (SeedSigner/seedsigner#1043, #1060, #1073, #1087)
                ScreenshotConfig(psbt_views.PSBTOpReturnView, screenshot_name="PSBTOpReturnView_truncated",                   mock_context_manager=lambda: mock_load_psbt(BASE64_PSBT_WITH_OP_RETURN_TRUNCATED)),
                ScreenshotConfig(psbt_views.PSBTOpReturnView, screenshot_name="PSBTOpReturnView_empty",                       mock_context_manager=lambda: mock_load_psbt(BASE64_PSBT_WITH_OP_RETURN_EMPTY)),
                ScreenshotConfig(psbt_views.PSBTOverviewView, screenshot_name="PSBTOverviewView_op_return_burns_sats",                mock_context_manager=mock_psbt_with_one_burning_op_return_loaded),
                ScreenshotConfig(psbt_views.PSBTRiskWarningView, screenshot_name="PSBTRiskWarningView_op_return_burn",                mock_context_manager=mock_psbt_with_one_burning_op_return_loaded),
                ScreenshotConfig(psbt_views.PSBTMathView, screenshot_name="PSBTMathView_op_return_burns_sats",                        mock_context_manager=mock_psbt_with_one_burning_op_return_loaded),
                ScreenshotConfig(psbt_views.PSBTOpReturnView, dict(op_return_num=1), screenshot_name="PSBTOpReturnView_burns_sats",   mock_context_manager=mock_psbt_with_one_burning_op_return_loaded),
                ScreenshotConfig(psbt_views.PSBTSurplusDerivationPathsView),
                ScreenshotConfig(psbt_views.PSBTMixedDerivationPathTypesView),
                ScreenshotConfig(psbt_views.PSBTUnsupportedDerivationPathView),
                ScreenshotConfig(psbt_views.PSBTOutputOwnershipContradictionView),
                ScreenshotConfig(psbt_views.PSBTInputOwnershipContradictionView),
                ScreenshotConfig(psbt_views.PSBTUnsupportedScriptPathView),
                ScreenshotConfig(psbt_views.PSBTUnexpectedChangeDerivationPathView, dict(derivation_path=embit.bip32.parse_path("m/84h/1h/5h/1/0"))),
                ScreenshotConfig(psbt_views.PSBTUnverifiableMixedInputBasePathsView),
                ScreenshotConfig(psbt_views.PSBTUnsortedMultisigKeysView),
                ScreenshotConfig(psbt_views.PSBTInputDescriptorMismatchView),
                ScreenshotConfig(psbt_views.PSBTOutputOwnershipClaimFailedView),
                ScreenshotConfig(psbt_views.PSBTInputOwnershipClaimFailedView),
                ScreenshotConfig(psbt_views.PSBTNegativeFeeView),
                ScreenshotConfig(psbt_views.PSBTSeedCannotSignView),
                ScreenshotConfig(psbt_views.PSBTInputAmountVerificationFailedView),
                ScreenshotConfig(psbt_views.PSBTMissingInputUtxoView),
                ScreenshotConfig(psbt_views.PSBTFinalizeView,     mock_context_manager=mock_multisig_psbt_loaded),
                #ScreenshotConfig(PSBTSignedQRDisplayViewScreenshotConfig),
                ScreenshotConfig(psbt_views.PSBTSigningErrorView, mock_context_manager=mock_multisig_psbt_loaded),
            ],
            "Tools Views": [
                ScreenshotConfig(tools_views.ToolsMenuView),
                #ScreenshotConfig(ToolsImageEntropyLivePreviewView),
                #ScreenshotConfig(ToolsImageEntropyFinalImageView),
                ScreenshotConfig(tools_views.ToolsImageEntropyMnemonicLengthView),
                ScreenshotConfig(tools_views.ToolsDiceEntropyMnemonicLengthView),
                ScreenshotConfig(tools_views.ToolsDiceEntropyEntryView, dict(total_rolls=50)),
                ScreenshotConfig(tools_views.ToolsCalcFinalWordNumWordsView),
                ScreenshotConfig(tools_views.ToolsCalcFinalWordFinalizePromptView),
                ScreenshotConfig(tools_views.ToolsCalcFinalWordCoinFlipsView),
                ScreenshotConfig(tools_views.ToolsCalcFinalWordShowFinalWordView, screenshot_name="ToolsCalcFinalWordShowFinalWordView_pick_word"),
                ScreenshotConfig(tools_views.ToolsCalcFinalWordShowFinalWordView, dict(coin_flips="0010101"), screenshot_name="ToolsCalcFinalWordShowFinalWordView_coin_flips"),
                ScreenshotConfig(tools_views.ToolsCalcFinalWordDoneView),
                ScreenshotConfig(tools_views.ToolsAddressExplorerSelectSourceView),
                ScreenshotConfig(tools_views.ToolsAddressExplorerAddressTypeView, mock_context_manager=mock_multisig_wallet_descriptor_loaded),
                ScreenshotConfig(tools_views.ToolsAddressExplorerAddressListView),
                # ScreenshotConfig(tools_views.ToolsAddressExplorerAddressView),

                ScreenshotConfig(tools_views.ToolsTextQRTextEntryView, screenshot_name="ToolsTextQRTextEntryView_lowercase"),
                ScreenshotConfig(tools_views.ToolsTextQRTextEntryView, dict(initial_keyboard=ToolsTextQRTextEntryScreen.KEYBOARD__UPPERCASE_BUTTON_TEXT), screenshot_name="ToolsTextQRTextEntryView_uppercase"),
                ScreenshotConfig(tools_views.ToolsTextQRTextEntryView, dict(initial_keyboard=ToolsTextQRTextEntryScreen.KEYBOARD__DIGITS_BUTTON_TEXT),    screenshot_name="ToolsTextQRTextEntryView_digits"),
                ScreenshotConfig(tools_views.ToolsTextQRTextEntryView, dict(initial_keyboard=ToolsTextQRTextEntryScreen.KEYBOARD__SYMBOLS_1_BUTTON_TEXT), screenshot_name="ToolsTextQRTextEntryView_symbols_1"),
                ScreenshotConfig(tools_views.ToolsTextQRTextEntryView, dict(initial_keyboard=ToolsTextQRTextEntryScreen.KEYBOARD__SYMBOLS_2_BUTTON_TEXT), screenshot_name="ToolsTextQRTextEntryView_symbols_2"),
            ],
            "Luckfox Build Tools Views": [
                ScreenshotConfig(tools_views.ToolsMenuView, screenshot_name="ToolsMenuView_luckfox_build_tools", mock_context_manager=mock_luckfox_build_tools_enabled),
                ScreenshotConfig(resign_views.ToolsLuckfoxBuildToolsMenuView, mock_context_manager=mock_microsd_with_release),
                ScreenshotConfig(resign_views.ToolsLuckfoxBuildToolsMenuView, screenshot_name="ToolsLuckfoxBuildToolsMenuView_no_microsd", mock_context_manager=mock_microsd_absent),
                ScreenshotConfig(resign_views.ToolsLuckfoxSelectFolderView, dict(flow=dict(action=resign_views.ACTION__CHECK)), mock_context_manager=mock_microsd_with_release),
                ScreenshotConfig(resign_views.ToolsLuckfoxResultView, dict(title="Check Release", text=sample_check_text, finish="back"), screenshot_name="ToolsLuckfoxResultView_check_release"),
                ScreenshotConfig(resign_views.ToolsLuckfoxResultView, dict(title="Cannot continue", text="This release's rootfs verifier predates the forced check, so it cannot be turned on. Use a newer build.", finish="back"), screenshot_name="ToolsLuckfoxResultView_refused"),
                ScreenshotConfig(resign_views.ToolsResignReleaseStartView),
                ScreenshotConfig(resign_views.ToolsLuckfoxKeySourceView, dict(flow=dict(action=resign_views.ACTION__RESIGN))),
                ScreenshotConfig(resign_views.ToolsLuckfoxKeyFileView, dict(flow=dict(action=resign_views.ACTION__RESIGN, source=resign_views.KEY_SOURCE__MICROSD)), mock_context_manager=mock_microsd_with_release),
                ScreenshotConfig(resign_views.ToolsLuckfoxSeedKeeperKeysView, dict(flow=dict(action=resign_views.ACTION__RESIGN, source=resign_views.KEY_SOURCE__SEEDKEEPER)), mock_context_manager=mock_seedkeeper_with_keys),
                ScreenshotConfig(resign_views.ToolsLuckfoxSelectSeedView, dict(flow=dict(action=resign_views.ACTION__RESIGN, source=resign_views.KEY_SOURCE__BIP85))),
                ScreenshotConfig(resign_views.ToolsLuckfoxRsaIndexView, dict(flow=dict(action=resign_views.ACTION__RESIGN, seed_num=0))),
                ScreenshotConfig(resign_views.ToolsLuckfoxEd25519IndexView, dict(flow=dict(action=resign_views.ACTION__RESIGN, seed_num=0, rsa_index=0))),
                ScreenshotConfig(resign_views.ToolsResignConfirmView, dict(flow=dict(resign_flow, folder=release_dir)), mock_context_manager=mock_release_helpers),
                ScreenshotConfig(resign_views.ToolsLuckfoxUpdateImgDeletedView, dict(title="Resign Release", text=sample_resign_text)),
                ScreenshotConfig(resign_views.ToolsLuckfoxResultView, dict(title="Resign Release", text=sample_resign_text), screenshot_name="ToolsLuckfoxResultView_resign_all"),
                ScreenshotConfig(resign_views.ToolsRekeyMenuView),
                ScreenshotConfig(resign_views.ToolsLuckfoxResultView, dict(
                    title="Re-Key: Export Pubkeys",
                    text=("Public halves on the card (seedsigner-release-keys):\n"
                          "- release-rsa.pub\n- release-rootfs.pub\n\n"
                          "RSA fingerprint:\nbbeea6c72f9a1019db70d087ba3b180a\n\n"
                          "Rootfs key id:\nD5D9A7B90222B827\n\n"
                          "On the PC, with the card mounted:\n"
                          "  airgap-sign.py rekey <bundle> --card <mount>\n"
                          "  airgap-sign.py digests <bundle> --card <mount> --only rootfs\n\n"
                          "Then take the card back here and run Round 1."),
                    finish="main"),
                    screenshot_name="ToolsLuckfoxResultView_rekey_export"),
                ScreenshotConfig(resign_views.ToolsLuckfoxProvisionView, dict(flow=dict(action=resign_views.ACTION__PROVISION, folder=release_dir)), mock_context_manager=mock_release_helpers),
                ScreenshotConfig(resign_views.ToolsLuckfoxProvisionView, dict(flow=dict(action=resign_views.ACTION__PROVISION, folder=release_dir)), screenshot_name="ToolsLuckfoxProvisionView_warnings", mock_context_manager=mock_provision_warnings),
                ScreenshotConfig(resign_views.ToolsLuckfoxProvisionDoneView),
                ScreenshotConfig(resign_views.ToolsLuckfoxForceInfoView, dict(page=1), screenshot_name="ToolsLuckfoxForceInfoView_1"),
                ScreenshotConfig(resign_views.ToolsLuckfoxForceInfoView, dict(page=2), screenshot_name="ToolsLuckfoxForceInfoView_2"),
                ScreenshotConfig(resign_views.ToolsLuckfoxForceStateView, dict(flow=dict(action=resign_views.ACTION__FORCE, folder=release_dir)), screenshot_name="ToolsLuckfoxForceStateView_off", mock_context_manager=mock_release_helpers),
                ScreenshotConfig(resign_views.ToolsLuckfoxForceStateView, dict(flow=dict(action=resign_views.ACTION__FORCE, folder=release_dir)), screenshot_name="ToolsLuckfoxForceStateView_on", mock_context_manager=mock_force_on),
                ScreenshotConfig(resign_views.ToolsSignDigestStartView),
                ScreenshotConfig(resign_views.ToolsLuckfoxDangerZoneView),
                ScreenshotConfig(resign_views.ToolsLuckfoxArmWarningView),
                # Not screenshotted: the views that derive an RSA-2048 key or run the
                # OS tools before they show anything but a loading screen (Check
                # Release, Export, Resign/Force/Arm run). Their result screens are
                # covered above through ToolsLuckfoxResultView.
            ],
            "Settings Views": settings_views_list + [
                ScreenshotConfig(settings_views.IOTestView),
                ScreenshotConfig(settings_views.DonateView),
                ScreenshotConfig(settings_views.VersionView, mock_context_manager=mock_version_to_most_recent_release),
                ScreenshotConfig(settings_views.VersionView, screenshot_name="VersionView_current_git_state"),
                ScreenshotConfig(settings_views.SettingsIngestSettingsQRView, dict(data=settingsqr_data_persistent),     screenshot_name="SettingsIngestSettingsQRView_persistent"),
                ScreenshotConfig(settings_views.SettingsIngestSettingsQRView, dict(data=settingsqr_data_not_persistent), screenshot_name="SettingsIngestSettingsQRView_not_persistent"),
                ScreenshotConfig(settings_views.SettingsSelectionRequiredWarningView, dict(attr_name=SettingsConstants.SETTING__SCRIPT_TYPES)),
            ],
            "Smartcard Views": [
                ScreenshotConfig(smartcard_views.ToolsSmartcardMenuView),
                ScreenshotConfig(smartcard_views.ToolsSeedkeeperView),
                ScreenshotConfig(smartcard_views.ToolsSeedkeeperCardSettingsView),
                ScreenshotConfig(smartcard_views.ToolsCommonNdefView),
                ScreenshotConfig(smartcard_views.ToolsSatochipView),
                ScreenshotConfig(smartcard_views.ToolsSatochipCardSettingsView),
                ScreenshotConfig(smartcard_views.ToolsSatochipAdvancedView),
                ScreenshotConfig(smartcard_views.ToolsKeycardView),
                ScreenshotConfig(smartcard_views.ToolsKeycardAdvancedView),
                ScreenshotConfig(smartcard_views.ToolsSatodimeView),
                ScreenshotConfig(smartcard_views.ToolsSatodimeCardSettingsView),
                ScreenshotConfig(smartcard_views.ToolsSpecterDIYView),
                ScreenshotConfig(smartcard_views.ToolsSatochipDIYView),
                ScreenshotConfig(smartcard_views.ToolsJavacardKeysView),
                ScreenshotConfig(smartcard_views.SatochipExportXpubSigTypeView),
                ScreenshotConfig(smartcard_views.SatochipExportXpubScriptTypeView, dict(sig_type=SettingsConstants.SINGLE_SIG)),
                ScreenshotConfig(smartcard_views.SatochipLoadDescriptorScriptTypeView),
            ],
            "Password Generator Views": [
                ScreenshotConfig(password_generator_views.ToolsPasswordGeneratorTypeView),
                ScreenshotConfig(password_generator_views.ToolsPasswordStrengthView, dict(password_type=password_generator_views.PASSWORD_TYPE_DICEWARE_BIP39)),
                ScreenshotConfig(password_generator_views.ToolsPasswordEntropySourceView, dict(password_type=password_generator_views.PASSWORD_TYPE_DICEWARE_BIP39, strength_bits=128)),
                ScreenshotConfig(password_generator_views.ToolsPasswordReviewView, dict(password="correct horse battery staple")),
                ScreenshotConfig(password_generator_views.ToolsPasswordSaveView, dict(password="correct horse battery staple")),
            ],
            "MicroSD Views": [
                ScreenshotConfig(microsd_views.ToolsMicroSDMenuView),
                ScreenshotConfig(microsd_views.ToolsMicroSDFlashView),
                ScreenshotConfig(microsd_views.ToolsMicroSDVerifyWarningView),
                ScreenshotConfig(microsd_views.ToolsMicroSDWipeZeroView),
                ScreenshotConfig(microsd_views.ToolsMicroSDWipeRandomView),
            ],
            "Misc Error Views": [
                ScreenshotConfig(NotYetImplementedView),
                ScreenshotConfig(UnhandledExceptionView, dict(error=["IndexError", "line 1, in some_buggy_code.py", "list index out of range"])),
                ScreenshotConfig(CameraConnectionErrorView),
                ScreenshotConfig(NetworkMismatchErrorView, dict(derivation_path="m/84'/1'/0'")),
                ScreenshotConfig(OptionDisabledView,       dict(settings_attr=SettingsConstants.SETTING__MESSAGE_SIGNING)),
                ScreenshotConfig(scan_views.ScanInvalidQRTypeView)
            ]
        }

        return screenshot_sections


    def screencap_view(screenshot_config: ScreenshotConfig):
        # Block until we have exclusive access to the screenshot renderer. Without this
        # we were occasionally running into confusing race conditions where the next
        # screenshot would begin rendering over the previous one. Claiming the lock
        # guarantees that the previous screenshot has been fully rendered and saved.
        with screenshot_renderer.lock:
            screenshot_renderer.set_screenshot_filename(f"{screenshot_config.screenshot_name}.png")

        controller = Controller.get_instance()
        toast_thread = screenshot_config.toast_thread
        try:
            print(f"Running {screenshot_config.screenshot_name}")
            try:
                cur_count = screenshot_renderer.render_count

                # Activate the (optional) context manager for this screenshot to activate
                # any specialized mocks.
                with screenshot_config.mock_context_manager():
                    # Set up and run the target View
                    screenshot_config.View_cls(**screenshot_config.view_kwargs).run()

                if screenshot_renderer.render_count == cur_count:
                    # The View didn't actually render anything
                    raise Exception(f"{screenshot_config.screenshot_name} did not render a screenshot. Verify that its `run_screen()` is reachable by the screenshot generator.")

            except ScreenshotComplete:
                # The target View has run and its Screen has rendered what it needs to
                if toast_thread is not None:
                    # Now run the Toast so it can render on top of the current image buffer
                    controller.activate_toast(toast_thread)
                    while controller.toast_notification_thread.is_alive():
                        # Give the Toast a moment to complete its work
                        time.sleep(0.01)

                print(f"Completed {screenshot_config.screenshot_name}")

        except Exception as e:
            # Something else went wrong
            from traceback import print_exc
            print_exc()
            raise e
        finally:
            if toast_thread and toast_thread.is_alive():
                toast_thread.stop()
                toast_thread.join()


    # Parse the main `l10n/messages.pot` for overall stats
    messages_source_path = os.path.join(pathlib.Path(__file__).parent.resolve().parent.resolve().parent.resolve(), "l10n", "messages.pot")
    with open(messages_source_path, 'r', encoding='utf-8') as messages_source_file:
        num_source_messages = messages_source_file.read().count("msgid \"") - 1

    locale_tuple_list = [locale_tuple for locale_tuple in SettingsConstants.get_detected_languages() if locale_tuple[0] == locale]
    if not locale_tuple_list:
        raise Exception(f"Invalid locale: {locale}")

    locale, display_name = locale_tuple_list[0]

    Settings.get_instance().set_value(SettingsConstants.SETTING__LOCALE, value=locale)

    locale_readme = f"""# SeedSigner Screenshots: {display_name}\n"""

    # Report the translation progress
    if locale != SettingsConstants.LOCALE__ENGLISH:
        try:
            repo_root = pathlib.Path(__file__).parent.resolve().parent.resolve().parent.resolve()

            def count_translated(po_path) -> int:
                with open(po_path, 'r', encoding='utf-8') as translation_file:
                    contents = translation_file.read()
                return contents.count("msgid \"") - contents.count("""msgstr ""\n\n""") - 1

            translated_messages_path = os.path.join(repo_root, "src", "seedsigner", "resources", "seedsigner-translations", "l10n", locale, "LC_MESSAGES", "messages.po")
            num_locale_translations = count_translated(translated_messages_path)

            # Fork overlay translations (see l10n/fork_translations.py) count
            # toward coverage too; they're merged into the .mo at compile time.
            fork_overlay_path = os.path.join(repo_root, "l10n", "fork", locale, "messages.po")
            if os.path.isfile(fork_overlay_path):
                num_locale_translations += count_translated(fork_overlay_path)

            if locale != "en":
                locale_readme += f"## Translation progress: {num_locale_translations / num_source_messages:.1%}\n\n"
            locale_readme += "---\n\n"
        except Exception as e:
            from traceback import print_exc
            print_exc()

    for section_name, screenshot_list in setup_screenshots(locale).items():
        subdir = section_name.lower().replace(" ", "_")
        screenshot_renderer.set_screenshot_path(os.path.join(screenshot_root, locale, subdir))
        locale_readme += "\n\n---\n\n"
        locale_readme += f"## {section_name}\n\n"
        locale_readme += """<table style="border: 0;">"""
        locale_readme += f"""<tr><td align="center">"""
        for screenshot_config in screenshot_list:
            screencap_view(screenshot_config)
            locale_readme += """  <table align="left" style="border: 1px solid gray;">"""
            locale_readme += f"""<tr><td align="center">{screenshot_config.screenshot_name}<br/><br/><img src="{subdir}/{screenshot_config.screenshot_name}.png"></td></tr>"""
            locale_readme += """</table>\n"""

        locale_readme += "</td></tr></table>"

    with open(os.path.join(screenshot_root, locale, "README.md"), 'w', encoding='utf-8') as readme_file:
        readme_file.write(locale_readme)

    print(f"Done with locale: {locale}.")

    # Write the main README; ensure it writes all locales, not just the one that may
    # have been specified for this run.
    with open(os.path.join("tests", "screenshot_generator", "template.md"), 'r', encoding='utf-8') as readme_template:
        main_readme = readme_template.read()

    for locale, display_name in SettingsConstants.get_detected_languages():
        main_readme += f"* [{display_name}]({locale}/README.md)\n"

    with open(os.path.join(screenshot_root, "README.md"), 'w', encoding='utf-8') as readme_file:
        readme_file.write(main_readme)

    print(f"Screenshots rendered: {screenshot_renderer.render_count}")
