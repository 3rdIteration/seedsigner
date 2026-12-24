"""
App-side driver for the "Seed typo recovery (BTCRecover)" tool.

BTCRecover runs in a child process (``btcrecover_typo_runner.py``); see that
file for why, and for the line protocol parsed here. This module starts the
child, feeds it the mnemonic over stdin, follows its progress on a background
thread and exposes a small, thread-safe snapshot for the UI to poll.

Demo tool: it checks BIP39 wallets only, 10 addresses deep, using the first two
phases of a default ``seedrecover.py`` run. Nothing is sent over a network or
written to disk.
"""
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

RUNNER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "btcrecover_typo_runner.py")
PROTOCOL_PREFIX = "@@SSBTCR "
DEFAULT_BTCRECOVER_DIRS = ("/opt/btcrecover",)

ADDR_LIMIT = 10


def _phases_from_env(default=(1, 2)) -> tuple:
    """
    Which phases of BTCRecover's default plan to run. Defaults to the first two.
    An OS image can set SEEDSIGNER_BTCRECOVER_PHASES=1 to run only phase 1 (up to
    two small mistakes, no whole-word replacement) if phase 2 proves too slow.
    """
    raw = os.environ.get("SEEDSIGNER_BTCRECOVER_PHASES", "")
    try:
        phases = tuple(int(p) for p in raw.split(",") if p.strip())
    except ValueError:
        phases = ()
    return phases or default


PHASES = _phases_from_env()

STATUS_STARTING = "starting"
STATUS_RUNNING = "running"
STATUS_FOUND = "found"
STATUS_NOT_FOUND = "not_found"
STATUS_ERROR = "error"
STATUS_CANCELLED = "cancelled"
FINAL_STATUSES = (STATUS_FOUND, STATUS_NOT_FOUND, STATUS_ERROR, STATUS_CANCELLED)

_PHASE_RE = re.compile(r"Phase (\d+)/(\d+): (.*)")
_WILL_TRY_RE = re.compile(r"Will try ([\d,]+) passwords")
_PROGRESS_BAR_RE = re.compile(r"^\s*(\d+) of (\d+) \[")


def find_btcrecover_dir() -> Optional[str]:
    candidates = [os.environ.get("SEEDSIGNER_BTCRECOVER_DIR")] + list(DEFAULT_BTCRECOVER_DIRS)
    for path in candidates:
        if path and os.path.isfile(os.path.join(path, "btcrecover", "btcrseed", "__init__.py")):
            return path
    return None


def is_available() -> bool:
    """True when this OS image ships BTCRecover (SeedSigner OS demo builds)."""
    return find_btcrecover_dir() is not None


def describe_changes(original: list[str], recovered: list[str]) -> list[str]:
    """Human-readable list of the words BTCRecover changed, e.g. '#6: absorb > abandon'."""
    if len(original) != len(recovered):
        return []
    return [
        f"#{i + 1}: {old} > {new}"
        for i, (old, new) in enumerate(zip(original, recovered))
        if old != new
    ]


@dataclass
class TypoRecoverySnapshot:
    status: str = STATUS_STARTING
    phase_num: int = 0
    phase_count: int = len(PHASES)
    phase_description: str = ""
    done: int = 0
    total: Optional[int] = None
    started_at: float = field(default_factory=time.monotonic)
    finished_at: Optional[float] = None
    backend: str = ""
    mnemonic: Optional[list[str]] = None
    message: str = ""

    @property
    def elapsed(self) -> float:
        return (self.finished_at or time.monotonic()) - self.started_at

    @property
    def fraction(self) -> Optional[float]:
        if not self.total:
            return None
        return max(0.0, min(1.0, self.done / self.total))


class TypoRecoveryJob:
    """
    One BTCRecover run. Usage:

        job = TypoRecoveryJob(words, address)
        job.start()
        while not job.is_finished: snapshot = job.snapshot(); ...
        job.cancel()  # at any time
    """
    def __init__(self, mnemonic: list[str], address: str, language: str = "en",
                 addr_limit: int = ADDR_LIMIT, phases=PHASES,
                 btcrecover_dir: Optional[str] = None, python: str = None):
        self._mnemonic = " ".join(mnemonic)
        self.address = address
        self.language = language
        self.addr_limit = addr_limit
        self.phases = tuple(phases)
        self.btcrecover_dir = btcrecover_dir or find_btcrecover_dir()
        self.python = python or sys.executable
        self._lock = threading.Lock()
        self._state = TypoRecoverySnapshot(phase_count=len(self.phases))
        self._proc: Optional[subprocess.Popen] = None
        self._reader: Optional[threading.Thread] = None
        self._cancelled = False


    def build_command(self) -> list[str]:
        cmd = [
            self.python, "-u", RUNNER_PATH,
            "--address", self.address,
            "--addr-limit", str(self.addr_limit),
            "--phases", ",".join(str(p) for p in self.phases),
            "--language", self.language,
        ]
        if self.btcrecover_dir:
            cmd += ["--btcrecover-dir", self.btcrecover_dir]
        return cmd


    def start(self):
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"  # don't write .pyc files
        env["PYTHONUNBUFFERED"] = "1"
        self._proc = subprocess.Popen(
            self.build_command(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
        )
        # The mnemonic goes over the pipe, never on the command line.
        try:
            self._proc.stdin.write((self._mnemonic + "\n").encode("utf-8"))
            self._proc.stdin.close()
        except BrokenPipeError:
            pass
        self._mnemonic = None

        with self._lock:
            self._state.status = STATUS_RUNNING
        self._reader = threading.Thread(target=self._read_output, daemon=True)
        self._reader.start()


    def cancel(self):
        self._cancelled = True
        proc = self._proc
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        with self._lock:
            if self._state.status not in FINAL_STATUSES:
                self._state.status = STATUS_CANCELLED
                self._state.finished_at = time.monotonic()


    @property
    def is_finished(self) -> bool:
        with self._lock:
            return self._state.status in FINAL_STATUSES


    def snapshot(self) -> TypoRecoverySnapshot:
        with self._lock:
            s = self._state
            return TypoRecoverySnapshot(**{k: getattr(s, k) for k in s.__dataclass_fields__})


    def _read_output(self):
        buf = b""
        stream = self._proc.stdout
        while True:
            chunk = stream.read1(4096) if hasattr(stream, "read1") else stream.read(4096)
            if not chunk:
                break
            buf += chunk
            # btcrecover's progress bar redraws with '\r'
            parts = re.split(rb"[\r\n]", buf)
            buf = parts.pop()
            for raw in parts:
                self.handle_line(raw.decode("utf-8", errors="replace"))
        if buf:
            self.handle_line(buf.decode("utf-8", errors="replace"))

        returncode = self._proc.wait()
        with self._lock:
            if self._state.status not in FINAL_STATUSES:
                if self._cancelled:
                    self._state.status = STATUS_CANCELLED
                else:
                    self._state.status = STATUS_ERROR
                    self._state.message = self._state.message or f"BTCRecover exited ({returncode})"
            self._state.finished_at = self._state.finished_at or time.monotonic()


    def handle_line(self, line: str):
        """Parse one line of child output (public for tests)."""
        line = line.strip()
        if not line:
            return

        with self._lock:
            state = self._state
            if line.startswith(PROTOCOL_PREFIX):
                try:
                    event = json.loads(line[len(PROTOCOL_PREFIX):])
                except ValueError:
                    return
                kind = event.get("event")
                if kind == "backend":
                    state.backend = event.get("name", "")
                elif kind == "phases":
                    state.phase_count = event.get("count", state.phase_count)
                elif kind == "progress":
                    state.done = int(event.get("done") or 0)
                    if event.get("total"):
                        state.total = int(event["total"])
                elif kind == "result":
                    status = event.get("status")
                    if status == STATUS_FOUND:
                        state.mnemonic = event.get("mnemonic", "").split()
                        state.done = state.total or state.done
                    state.status = status if status in FINAL_STATUSES else STATUS_ERROR
                    state.message = event.get("message", "")
                    state.finished_at = time.monotonic()
                return

            # Never log the raw output: on a match BTCRecover's own lines can
            # contain seed words.
            m = _PHASE_RE.search(line)
            if m:
                state.phase_num = int(m.group(1))
                state.phase_count = int(m.group(2))
                state.phase_description = m.group(3).strip()
                state.done = 0
                state.total = None
                return

            m = _WILL_TRY_RE.search(line)
            if m:
                state.total = int(m.group(1).replace(",", ""))
                return

            m = _PROGRESS_BAR_RE.search(line)
            if m:
                state.done = int(m.group(1))
                state.total = int(m.group(2))
