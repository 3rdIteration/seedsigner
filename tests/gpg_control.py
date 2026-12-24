"""
Known GnuPG fault for tests that put a cv25519 (ed25519-family encryption) secret key
through GnuPG.

With libgcrypt 1.12 (GnuPG 2.4.8 on Ubuntu 26.04, the GitHub ubuntu-latest runner since
November 2026; also GnuPG 2.4.9 in Git for Windows), a cv25519 secret key that was
imported -- rather than generated in that keyring -- often cannot be exported
(`--export-secret-keys`) or used to decrypt: gpg-agent reports "Bad secret key". It
hits keys GnuPG generated itself and then re-imported, and whether it shows varies from
key to key and with the user ID, so it is not a property of SeedSigner's keys: the agent
stores byte-identical key material that works in other keyrings. GnuPG 2.4.4 /
libgcrypt 1.10 (Ubuntu 24.04) and 2.4.7 / 1.11 (Debian trixie, the pairing SeedSigner
OS builds) handle the same keys without error.

Tests skip only their cv25519 step on libgcrypt 1.12.x, run in full elsewhere, and
resume by themselves on a later libgcrypt. Reproduce with
`docker/ci/run.sh --base ubuntu:26.04 -k ed25519 -rs`.
"""
import re
import subprocess
from functools import lru_cache

SKIP_REASON = (
    "GnuPG with libgcrypt 1.12 cannot reliably export or decrypt with an imported "
    "cv25519 key, including keys GnuPG generated itself (see tests/gpg_control.py)"
)


@lru_cache(maxsize=None)
def libgcrypt_version() -> str | None:
    """The libgcrypt version `gpg --version` reports, or None if gpg is unavailable."""
    try:
        out = subprocess.run(["gpg", "--version"], capture_output=True, text=True).stdout
    except OSError:
        return None
    match = re.search(r"^libgcrypt\s+(\S+)", out, re.MULTILINE)
    return match.group(1) if match else None


def imported_cv25519_is_unreliable() -> bool:
    """True on the libgcrypt release line with the fault described above."""
    version = libgcrypt_version()
    return version is not None and version.startswith("1.12.")
