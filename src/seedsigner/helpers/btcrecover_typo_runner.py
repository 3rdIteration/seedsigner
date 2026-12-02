#!/usr/bin/env python3
"""
Standalone child process for the "Seed typo recovery (BTCRecover)" tool.

The SeedSigner UI starts this file with ``sys.executable`` (see
``seedsigner.helpers.btcrecover_typo``) instead of importing BTCRecover into the
app process, because:

* btcrseed keeps its state in module globals, calls ``sys.exit()`` on bad input
  and may start ``multiprocessing`` workers -- none of which should happen
  inside the process that owns the display, buttons and camera;
* a child process can be cancelled at any moment (``terminate()``), which an
  in-process run on a background thread cannot;
* all memory BTCRecover allocates is returned to the OS when the child exits
  (the Pi Zero has 512MB, the Luckfox Pico Mini 64MB).

This file deliberately imports nothing from ``seedsigner`` so it can run with
only BTCRecover on ``sys.path``.

Protocol
--------
stdin:  one line, the (possibly mistyped) mnemonic. It is read from stdin rather
        than argv so it never appears in ``/proc/<pid>/cmdline``.
stdout: BTCRecover's own console output, plus machine-readable lines of the
        form ``@@SSBTCR <json>`` that the UI parses:
          {"event": "backend", "name": "..."}
          {"event": "phases", "count": N}
          {"event": "result", "status": "found", "mnemonic": "..."}
          {"event": "result", "status": "not_found"}
          {"event": "result", "status": "error", "message": "..."}

Nothing is written to disk: no autosave, no seed list, no bytecode.
"""
import argparse
import json
import os
import sys


PROTOCOL_PREFIX = "@@SSBTCR "

# The equivalent of the first two phases of a default seedrecover.py run.
DEFAULT_PHASES = (1, 2)


def emit(**payload):
    sys.stdout.write(PROTOCOL_PREFIX + json.dumps(payload) + "\n")
    sys.stdout.flush()


def install_embit_secp256k1_shim():
    """
    BTCRecover prefers coincurve, then wallycore, then a bundled pure-Python
    secp256k1 that is 10-100x slower. SeedSigner OS ships neither C library, but
    embit (already in the image) carries a prebuilt libsecp256k1 that it loads
    through ctypes. If that is what embit is using, expose it to BTCRecover
    under the small subset of the coincurve API BTCRecover calls.

    Returns the backend description, or None if the shim was not installed.
    """
    for name in ("coincurve", "wallycore"):
        try:
            __import__(name)
            return None  # a real C backend is available; let BTCRecover use it
        except Exception:
            pass

    try:
        from embit.util import ctypes_secp256k1 as secp
    except Exception:
        return None  # embit fell back to pure Python too; nothing to gain

    import types

    def _copy(pub: bytes) -> bytes:
        # embit's tweak functions mutate their argument in place
        return pub[:1] + pub[1:]

    class PublicKey:
        def __init__(self, data: bytes = None, _internal: bytes = None):
            self._pub = _internal if _internal is not None else secp.ec_pubkey_parse(bytes(data))

        @classmethod
        def from_valid_secret(cls, secret: bytes):
            if not secp.ec_seckey_verify(bytes(secret)):
                raise ValueError("Invalid private key")
            return cls(_internal=secp.ec_pubkey_create(bytes(secret)))

        @classmethod
        def from_point(cls, x: int, y: int):
            return cls(b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big"))

        def format(self, compressed: bool = True) -> bytes:
            flag = secp.EC_COMPRESSED if compressed else secp.EC_UNCOMPRESSED
            return secp.ec_pubkey_serialize(self._pub, flag)

        def point(self):
            raw = self.format(compressed=False)
            return int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:65], "big")

        def multiply(self, scalar: bytes):
            pub = _copy(self._pub)
            secp.ec_pubkey_tweak_mul(pub, bytes(scalar))
            return PublicKey(_internal=pub)

        def combine(self, others):
            return PublicKey(_internal=secp.ec_pubkey_combine(self._pub, *[o._pub for o in others]))

    shim = types.ModuleType("coincurve")
    shim.PublicKey = PublicKey
    shim.__seedsigner_shim__ = True
    sys.modules["coincurve"] = shim
    return "libsecp256k1 via embit (ctypes)"


def find_btcrecover_dir(explicit: str = None) -> str:
    candidates = [explicit, os.environ.get("SEEDSIGNER_BTCRECOVER_DIR"), "/opt/btcrecover"]
    for path in candidates:
        if path and os.path.isfile(os.path.join(path, "btcrecover", "btcrseed", "__init__.py")):
            return os.path.abspath(path)
    raise FileNotFoundError("BTCRecover not found (looked in: {})".format(
        ", ".join(p for p in candidates if p)))


def build_argv(mnemonic: str, address: str, addr_limit: int, language: str = "en") -> list:
    return [
        "--wallet-type", "bip39",
        "--mnemonic", mnemonic,
        "--language", language,  # e.g. "abandon"/"absorb" are also French words
        "--addrs", address,
        "--addr-limit", str(addr_limit),
        # Repeated 4x = duplicate checking fully off (each one lowers the level by
        # one). Dup-check tables grow with the search; RAM is 512MB on the Pi
        # Zero and 64MB on the Luckfox Pico Mini.
        "--no-dupchecks", "--no-dupchecks", "--no-dupchecks", "--no-dupchecks",
        "--dsw",            # no interactive security banner
        "--threads", "1",   # single core on both targets; avoids a worker pool
        "--skip-pre-start",  # the pre-start benchmark can cost up to 30s per phase
    ]
    # No --bip32-path: BTCRecover's BIP39 wallet loads its standard BTC path list
    # (derivationpath-lists/BTC.txt: m/44', m/49', m/84', m/86', m/0'/0) and keeps
    # only the paths whose script type matches the scanned address.


def install_progress_hook(min_interval: float = 1.0):
    """
    btcrpass draws a terminal progress bar (lib.progressbar) to stderr. Wrap its
    update() so the UI also gets a parseable {"event": "progress"} line, at most
    once per `min_interval` seconds.

    btcrpass turns the bar off when stdout is not a TTY (it is a pipe here), so
    its argument parsing is also wrapped to switch it back on.
    """
    import time
    from lib import progressbar
    from btcrecover.btcrpass import _engine as btcrpass_engine

    original_parse_arguments = btcrpass_engine.parse_arguments

    def parse_arguments(*args, arg_overrides=None, **kwargs):
        arg_overrides = dict(arg_overrides or {})
        arg_overrides["no_progress"] = False
        return original_parse_arguments(*args, arg_overrides=arg_overrides, **kwargs)

    btcrpass_engine.parse_arguments = parse_arguments

    original_update = progressbar.ProgressBar.update
    last = {"t": 0.0}

    def update(self, value=None):
        result = original_update(self, value)
        now = time.monotonic()
        if now - last["t"] >= min_interval:
            last["t"] = now
            total = self.maxval if isinstance(self.maxval, int) else None
            emit(event="progress", done=int(self.currval or 0), total=total)
        return result

    progressbar.ProgressBar.update = update


def limit_phases(engine, phase_numbers):
    """Run only the given (1-based) phases of BTCRecover's own default plan."""
    original = engine.build_search_phases

    def build_search_phases(wallet, phase, phase_transform):
        phases = original(wallet, phase, phase_transform)
        if phase:  # an explicit --typos etc. was given; don't second-guess it
            return phases
        selected = [phases[n - 1] for n in phase_numbers if 0 < n <= len(phases)]
        emit(event="phases", count=len(selected))
        return selected

    engine.build_search_phases = build_search_phases


def run(mnemonic: str, address: str, addr_limit: int, phase_numbers, btcrecover_dir: str, language: str = "en") -> dict:
    sys.path.insert(0, btcrecover_dir)
    # BTCRecover opens its default derivation path lists relative to the CWD.
    os.chdir(btcrecover_dir)

    shim = install_embit_secp256k1_shim()

    from btcrecover import btcrseed
    from btcrecover.btcrseed import _engine
    from btcrecover import crypto_backends

    emit(event="backend", name=shim or crypto_backends.BACKEND_NAME)

    install_progress_hook()
    limit_phases(_engine, phase_numbers)
    btcrseed.register_autodetecting_wallets()

    try:
        mnemonic_found, _path_coin = btcrseed.main(build_argv(mnemonic, address, addr_limit, language))
    except SystemExit as e:
        return dict(status="error", message=str(e.code) if e.code not in (None, 0) else "btcrecover exited")

    if mnemonic_found:
        return dict(status="found", mnemonic=mnemonic_found)
    if mnemonic_found is None:
        return dict(status="error", message="interrupted")
    return dict(status="not_found")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--address", required=True)
    parser.add_argument("--addr-limit", type=int, default=10)
    parser.add_argument("--phases", default=",".join(str(p) for p in DEFAULT_PHASES))
    parser.add_argument("--btcrecover-dir", default=None)
    parser.add_argument("--language", default="en")
    args = parser.parse_args(argv)

    mnemonic = " ".join(sys.stdin.readline().split())
    if not mnemonic:
        emit(event="result", status="error", message="no mnemonic on stdin")
        return 2

    try:
        phase_numbers = [int(p) for p in args.phases.split(",") if p.strip()]
        result = run(mnemonic, args.address.strip(), args.addr_limit, phase_numbers,
                     find_btcrecover_dir(args.btcrecover_dir), args.language)
    except Exception as e:
        result = dict(status="error", message="{}: {}".format(type(e).__name__, e))

    emit(event="result", **result)
    return 0 if result["status"] != "error" else 1


if __name__ == "__main__":
    sys.exit(main())
