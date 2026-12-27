from gettext import gettext as _
from seedsigner.helpers.l10n import mark_for_translation as _mft
from pathlib import Path

from Cryptodome.Cipher import AES


class TapsignerBackupError(Exception):
    """Raised when a TAPSIGNER backup cannot be processed."""


DECRYPTION_ERROR_TEXT = _mft("Unable to decrypt backup. Check backup key.")


def decode_tapsigner_backup(path: Path, backup_key_hex: str) -> tuple[str, str | None]:
    if not path.is_file():
        raise TapsignerBackupError(_("Backup file not found."))

    key_hex = backup_key_hex.strip().lower()
    if len(key_hex) != 32:
        raise TapsignerBackupError(_("Backup key must be 32 hex characters."))

    try:
        key = bytes.fromhex(key_hex)
    except ValueError as exc:
        raise TapsignerBackupError(_("Backup key is not valid hex.")) from exc

    encrypted = path.read_bytes()
    if not encrypted:
        raise TapsignerBackupError(_("Backup file is empty."))

    cipher = AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=0)
    decrypted = cipher.decrypt(encrypted)

    text = decrypted.decode("utf-8", errors="ignore").replace("\r", "")
    lines = [line.strip() for line in text.split("\n") if line.strip()]

    if not lines:
        raise TapsignerBackupError(_(DECRYPTION_ERROR_TEXT))

    xprv = lines[0]
    if not xprv.startswith("xprv"):
        raise TapsignerBackupError(_(DECRYPTION_ERROR_TEXT))

    derivation_path = lines[1] if len(lines) > 1 else None
    return xprv, derivation_path

