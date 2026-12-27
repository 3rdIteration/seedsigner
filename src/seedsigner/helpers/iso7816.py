"""Common ISO/IEC 7816-4 status word helpers.

This module centralizes known ISO/IEC 7816-4 status words so that
smartcard-related components can provide more helpful error messages.
The dictionary can easily be extended as additional codes are
encountered.
"""
from __future__ import annotations

from gettext import gettext as _
from seedsigner.helpers.l10n import mark_for_translation as _mft
from typing import Dict

# Mapping of status word integers to human-friendly descriptions.
# Only a subset of the full ISO/IEC 7816-4 table is included here; add to this
# list as new codes are encountered in the wild.
ISO7816_STATUS_WORDS: Dict[int, str] = {
    0x6300: _mft("State of non-volatile memory unchanged"),
    0x6400: _mft("State of non-volatile memory change is expected"),
    0x6700: _mft("Wrong length"),
    0x6982: _mft("Security status not satisfied"),
    0x6985: _mft("Conditions of use not satisfied"),
    0x6A80: _mft("Incorrect parameters in the data field"),
    0x6A82: _mft("File not found"),
    0x6A83: _mft("Record not found"),
    0x6A84: _mft("Not enough memory space"),
    0x6A86: _mft("Incorrect parameters P1 P2"),
    0x6A88: _mft("Referenced data not found"),
    0x6B00: _mft("Wrong parameters P1 P2"),
    # Commonly returned when a command isn't implemented by the card's
    # firmware. Keep the wording simple so users understand the feature
    # isn't available on their card/app.
    0x6D00: _mft("Feature not supported for this applet"),
    0x6E00: _mft("Class not supported"),
    0x6F00: _mft("Unknown error, no precise diagnosis"),
    0x9000: _mft("Success"),
    # Proprietary 0x9Cxx range used by the Satochip/SeedKeeper JavaCard applets
    # (see pysatochip's JCconstants.SEEDKEEPER_LOG_RES_DIC). These are not part
    # of ISO/IEC 7816-4 but surface through the same sw1/sw2 plumbing.
    0x9C01: _mft("No memory left on card"),
    0x9C03: _mft("Operation not allowed"),
    0x9C04: _mft("Card setup not done"),
    0x9C05: _mft("Feature unsupported"),
    0x9C08: _mft("Secret not found"),
    0x9C0B: _mft("Invalid signature"),
    0x9C0C: _mft("Identity blocked"),
    0x9C0F: _mft("Invalid parameter"),
    0x9C10: _mft("Incorrect P1"),
    0x9C11: _mft("Incorrect P2"),
    0x9C30: _mft("Lock error"),
    0x9C31: _mft("Export not allowed"),
    0x9C32: _mft("Import data too long"),
    0x9C33: _mft("Wrong MAC during import"),
    0x9C38: _mft("Wrong secret type"),
    # Satodime only, and only over a contactless reader: the applet skips the
    # unlock-code check entirely on a contact interface, so these two never appear
    # there. They mean the caller does not hold the card's unlock secret.
    0x9C50: _mft("Wrong unlock counter"),
    0x9C51: _mft("Wrong unlock code"),
    # Satodime only: the slot is not in the right state for the requested command.
    # SEAL accepts only Uninitialized slots; UNSEAL only Sealed ones. A slot that
    # was sealed and then spent (state Unsealed) can never be re-sealed.
    0x9C52: _mft("Incorrect keyslot state"),
    0x9C54: _mft("Unknown protocol media"),
    0x9CFF: _mft("Card internal error"),
}

def format_sw_error(sw1: int, sw2: int) -> str:
    """Return a human friendly description of an ISO7816 status word.

    Args:
        sw1: First status byte.
        sw2: Second status byte.

    Returns:
        Description string that includes the hexadecimal status word. For
        unknown codes, a generic "unknown" message is returned.
    """
    status_word = (sw1 << 8) | sw2
    if sw1 == 0x63 and (sw2 & 0xF0) == 0xC0:
        tries_left = sw2 & 0x0F
        return _("PIN is incorrect.\nAttempts remaining: {}").format(tries_left) + f" ({status_word:#06x})"
    description = ISO7816_STATUS_WORDS.get(status_word)
    if description:
        return f"{_(description)} ({status_word:#06x})"
    return _("Unknown status word: {}").format(f"{status_word:#06x}")
