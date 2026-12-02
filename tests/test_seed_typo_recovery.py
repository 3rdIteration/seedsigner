# Must import test base before the Controller
from base import FlowTest, FlowStep

import json
import sys
from unittest import mock

import pytest

from seedsigner.controller import Controller
from seedsigner.gui.screens.screen import RET_CODE__BACK_BUTTON
from seedsigner.helpers import btcrecover_typo, btcrecover_typo_runner
from seedsigner.views import seed_typo_recovery_views as typo_views
from seedsigner.views import seed_views, tools_views
from seedsigner.views.view import MainMenuView


# DEMO ONLY: the public BIP39 test vector "abandon x11 about" with word #6
# changed to "absorb". The typo still passes the 12-word checksum (1 in 16).
DEMO_REAL = ["abandon"] * 11 + ["about"]
DEMO_TYPO = ["abandon"] * 5 + ["absorb"] + ["abandon"] * 5 + ["about"]
DEMO_ADDRESS = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"  # m/84'/0'/0'/0/0 of DEMO_REAL


def _protocol(**payload) -> str:
    return btcrecover_typo.PROTOCOL_PREFIX + json.dumps(payload)


class TestTypoRecoveryJobParsing:
    def _job(self):
        return btcrecover_typo.TypoRecoveryJob(DEMO_TYPO, DEMO_ADDRESS, btcrecover_dir="/nonexistent", python="python3")

    def test_mnemonic_is_not_on_the_command_line(self):
        cmd = self._job().build_command()
        assert not any(word in cmd for word in ("absorb", " ".join(DEMO_TYPO)))
        assert cmd[cmd.index("--address") + 1] == DEMO_ADDRESS
        assert cmd[cmd.index("--addr-limit") + 1] == "10"
        assert cmd[cmd.index("--phases") + 1] == "1,2"

    def test_parses_phases_and_progress(self):
        job = self._job()
        job.handle_line(_protocol(event="backend", name="coincurve"))
        job.handle_line(_protocol(event="phases", count=2))
        job.handle_line("2026-01-01 00:00:00 : Phase 2/2: 1 mistake which can be an entirely different seed word.")
        job.handle_line("Will try 24,568 passwords, ETA 6 seconds ...")
        job.handle_line(_protocol(event="progress", done=1234, total=24568))
        snap = job.snapshot()
        assert (snap.backend, snap.phase_num, snap.phase_count) == ("coincurve", 2, 2)
        assert (snap.done, snap.total) == (1234, 24568)
        assert 0.05 < snap.fraction < 0.06

        job.handle_line("2400 of 24568 [###-----] 0:00:01, ETA:  0:00:05")
        assert job.snapshot().done == 2400

    def test_parses_found_and_not_found(self):
        job = self._job()
        job.handle_line(_protocol(event="result", status="found", mnemonic=" ".join(DEMO_REAL)))
        assert job.is_finished
        assert job.snapshot().mnemonic == DEMO_REAL

        job = self._job()
        job.handle_line(_protocol(event="result", status="not_found"))
        assert job.snapshot().status == btcrecover_typo.STATUS_NOT_FOUND

    def test_unknown_result_status_is_an_error(self):
        job = self._job()
        job.handle_line(_protocol(event="result", status="weird"))
        assert job.snapshot().status == btcrecover_typo.STATUS_ERROR

    def test_describe_changes(self):
        assert btcrecover_typo.describe_changes(DEMO_TYPO, DEMO_REAL) == ["#6: absorb > abandon"]
        assert btcrecover_typo.describe_changes(DEMO_TYPO, DEMO_REAL[:11]) == []

    def test_is_available_follows_env(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SEEDSIGNER_BTCRECOVER_DIR", str(tmp_path))
        monkeypatch.setattr(btcrecover_typo, "DEFAULT_BTCRECOVER_DIRS", ())
        assert not btcrecover_typo.is_available()
        (tmp_path / "btcrecover" / "btcrseed").mkdir(parents=True)
        (tmp_path / "btcrecover" / "btcrseed" / "__init__.py").write_text("")
        assert btcrecover_typo.is_available()


class TestRunner:
    def test_argv_is_bip39_only_10_deep(self):
        argv = btcrecover_typo_runner.build_argv(" ".join(DEMO_TYPO), DEMO_ADDRESS, 10)
        assert argv[argv.index("--wallet-type") + 1] == "bip39"
        assert argv[argv.index("--addr-limit") + 1] == "10"
        assert argv[argv.index("--addrs") + 1] == DEMO_ADDRESS
        # Duplicate checking fully disabled to save RAM
        assert argv.count("--no-dupchecks") == 4
        # No explicit typo options: the phases come from BTCRecover's default plan
        assert "--typos" not in argv and "--big-typos" not in argv

    def test_limit_phases_keeps_the_first_two_default_phases(self, capsys):
        default_plan = [dict(typos=2), dict(typos=1, big_typos=1), dict(typos=2, big_typos=1, min_typos=2)]
        engine = mock.Mock()
        engine.build_search_phases = lambda wallet, phase, transform: [dict(p) for p in default_plan]
        btcrecover_typo_runner.limit_phases(engine, (1, 2))
        assert engine.build_search_phases(None, {}, {}) == default_plan[:2]
        assert '"phases"' in capsys.readouterr().out

    def test_limit_phases_respects_explicit_phase(self):
        engine = mock.Mock()
        engine.build_search_phases = lambda wallet, phase, transform: [phase]
        btcrecover_typo_runner.limit_phases(engine, (1, 2))
        assert engine.build_search_phases(None, dict(typos=3), {}) == [dict(typos=3)]

    def test_embit_shim_matches_reference(self, monkeypatch):
        try:
            from embit.util import ctypes_secp256k1  # noqa: F401
        except Exception:
            pytest.skip("embit is using its pure-Python secp256k1 here")
        monkeypatch.setitem(sys.modules, "coincurve", None)
        monkeypatch.setitem(sys.modules, "wallycore", None)
        assert btcrecover_typo_runner.install_embit_secp256k1_shim()
        shim = sys.modules["coincurve"]
        assert getattr(shim, "__seedsigner_shim__", False)

        from embit.ec import PrivateKey
        secret = bytes(31) + b"\x07"
        reference = PrivateKey(secret).get_public_key()
        pub = shim.PublicKey.from_valid_secret(secret)
        assert pub.format(compressed=True) == reference.sec()
        x, y = pub.point()
        assert shim.PublicKey.from_point(x, y).format() == reference.sec()
        # 7*G multiplied by 2 == 14*G
        doubled = pub.multiply(bytes(31) + b"\x02").format()
        assert doubled == PrivateKey(bytes(31) + b"\x0e").get_public_key().sec()
        assert pub.format() == reference.sec()  # multiply() must not mutate


class FakeJob:
    """Stands in for TypoRecoveryJob so the flow test needs no BTCRecover."""
    instances = []
    result_status = btcrecover_typo.STATUS_FOUND

    def __init__(self, mnemonic, address, language="en", **kwargs):
        self.mnemonic = list(mnemonic)
        self.address = address
        self.started = False
        self.cancelled = False
        FakeJob.instances.append(self)

    def start(self):
        self.started = True

    def cancel(self):
        self.cancelled = True

    def snapshot(self):
        snap = btcrecover_typo.TypoRecoverySnapshot(status=FakeJob.result_status)
        if FakeJob.result_status == btcrecover_typo.STATUS_FOUND:
            snap.mnemonic = list(DEMO_REAL)
        return snap


class TestSeedTypoRecoveryFlow(FlowTest):
    def setup_method(self):
        super().setup_method()
        FakeJob.instances = []
        FakeJob.result_status = btcrecover_typo.STATUS_FOUND
        self._patches = [
            mock.patch.object(typo_views.ToolsSeedTypoRecoveryRunView, "job_cls", FakeJob),
            mock.patch.object(btcrecover_typo, "is_available", return_value=True),
        ]
        for p in self._patches:
            p.start()

    def teardown_method(self):
        for p in self._patches:
            p.stop()
        super().teardown_method()

    def _entry_steps(self):
        steps = [
            FlowStep(MainMenuView, button_data_selection=MainMenuView.TOOLS),
            FlowStep(tools_views.ToolsMenuView, button_data_selection=tools_views.ToolsMenuView.SEED_TYPO_RECOVERY),
            FlowStep(typo_views.ToolsSeedTypoRecoveryIntroView, screen_return_value=0),
            FlowStep(typo_views.ToolsSeedTypoRecoveryNumWordsView, button_data_selection=typo_views.ToolsSeedTypoRecoveryNumWordsView.TWELVE),
        ]
        steps += [FlowStep(seed_views.SeedMnemonicEntryView, screen_return_value=word) for word in DEMO_TYPO]
        return steps

    def _load_address(self, view):
        view.decoder.add_data(DEMO_ADDRESS)

    def test_found_flow_accepts_typo_and_loads_corrected_seed(self):
        controller = Controller.get_instance()
        self.run_sequence(self._entry_steps() + [
            # No SeedMnemonicInvalidView even though the typo seed was entered
            FlowStep(typo_views.ToolsSeedTypoRecoveryScanAddressView, before_run=self._load_address),
            FlowStep(typo_views.ToolsSeedTypoRecoveryRunView, screen_return_value=btcrecover_typo.STATUS_FOUND),
            FlowStep(typo_views.ToolsSeedTypoRecoveryResultView, button_data_selection=typo_views.ToolsSeedTypoRecoveryResultView.LOAD),
            FlowStep(seed_views.SeedFinalizeView),
        ])
        job = FakeJob.instances[0]
        assert job.started and job.mnemonic == DEMO_TYPO and job.address == DEMO_ADDRESS
        assert controller.storage.get_pending_seed().mnemonic_list == DEMO_REAL

    def test_not_found_flow_discards_mnemonic(self):
        FakeJob.result_status = btcrecover_typo.STATUS_NOT_FOUND
        controller = Controller.get_instance()
        self.run_sequence(self._entry_steps() + [
            FlowStep(typo_views.ToolsSeedTypoRecoveryScanAddressView, before_run=self._load_address),
            FlowStep(typo_views.ToolsSeedTypoRecoveryRunView, screen_return_value=btcrecover_typo.STATUS_NOT_FOUND),
            FlowStep(typo_views.ToolsSeedTypoRecoveryResultView, button_data_selection=typo_views.ToolsSeedTypoRecoveryResultView.DONE),
            FlowStep(MainMenuView),
        ])
        assert controller.storage.pending_mnemonic == []

    def test_cancel_stops_the_job(self):
        self.run_sequence(self._entry_steps() + [
            FlowStep(typo_views.ToolsSeedTypoRecoveryScanAddressView, before_run=self._load_address),
            FlowStep(typo_views.ToolsSeedTypoRecoveryRunView, screen_return_value=RET_CODE__BACK_BUTTON),
            FlowStep(seed_views.SeedMnemonicEntryView),
        ])
        assert FakeJob.instances[0].cancelled
