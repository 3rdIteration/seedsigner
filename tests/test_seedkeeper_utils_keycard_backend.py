from types import SimpleNamespace

import pytest

from seedsigner.helpers import seedkeeper_utils


class DummyConnector:
    is_keycard_backend = False


class DummyKeycardConnector:
    is_keycard_backend = True


def test_init_card_connector_stale_keycard_pref_falls_back_for_seedkeeper(monkeypatch):
    """Regression: Keycard benchmark sets backend_preference='keycard', then loading

    from SeedKeeper should not crash with 'Keycard backend only supports satochip
    card flows' — instead it falls back to auto and uses the legacy connector.
    """
    called = {}

    def mock_legacy(init_card_filter):
        called["legacy"] = init_card_filter
        return DummyConnector()

    monkeypatch.setattr(seedkeeper_utils, "_init_legacy_connector", mock_legacy)

    # Simulate stale "keycard" preference from a previous Keycard flow
    connector = seedkeeper_utils._init_card_connector(
        ["seedkeeper"], backend_preference="keycard"
    )

    assert isinstance(connector, DummyConnector)
    assert not getattr(connector, "is_keycard_backend", False)
    # Legacy connector should be called with the seedkeeper filter
    assert called["legacy"] == ["seedkeeper"]


def test_init_card_connector_stale_keycard_pref_keeps_keycard_for_satochip(monkeypatch):
    """When backend_preference='keycard' and card_filter is ['satochip'], keycard

    backend should still be used (not fallen back to auto).
    """
    called = {}

    def mock_create(card_filter=None):
        called["keycard"] = card_filter
        return DummyKeycardConnector()

    monkeypatch.setattr(seedkeeper_utils.KeycardSatochipConnector, "create", mock_create)

    connector = seedkeeper_utils._init_card_connector(
        ["satochip"], backend_preference="keycard"
    )

    assert isinstance(connector, DummyKeycardConnector)
    assert called["keycard"] == ["satochip"]


def test_init_card_connector_prefers_keycard_when_forced(monkeypatch):
    monkeypatch.setenv("SEEDSIGNER_SMARTCARD_BACKEND", "keycard")

    called = {}

    def mock_create(card_filter=None):
        called["filter"] = card_filter
        return DummyConnector()

    monkeypatch.setattr(seedkeeper_utils.KeycardSatochipConnector, "create", mock_create)

    connector = seedkeeper_utils._init_card_connector(["satochip"])

    assert isinstance(connector, DummyConnector)
    assert called["filter"] == ["satochip"]


def test_init_card_connector_auto_falls_back_to_keycard(monkeypatch):
    monkeypatch.setenv("SEEDSIGNER_SMARTCARD_BACKEND", "auto")
    monkeypatch.setattr(
        seedkeeper_utils,
        "_init_legacy_connector",
        lambda init_card_filter: (_ for _ in ()).throw(RuntimeError("legacy failed")),
    )
    monkeypatch.setattr(
        seedkeeper_utils.KeycardSatochipConnector,
        "create",
        lambda card_filter=None: DummyConnector(),
    )

    connector = seedkeeper_utils._init_card_connector(["satochip"])
    assert isinstance(connector, DummyConnector)


def test_init_card_connector_auto_keeps_legacy_error_for_non_satochip(monkeypatch):
    monkeypatch.setenv("SEEDSIGNER_SMARTCARD_BACKEND", "auto")
    monkeypatch.setattr(
        seedkeeper_utils,
        "_init_legacy_connector",
        lambda init_card_filter: (_ for _ in ()).throw(RuntimeError("legacy failed")),
    )

    with pytest.raises(RuntimeError, match="legacy failed"):
        seedkeeper_utils._init_card_connector(["seedkeeper"])


def test_init_card_connector_respects_explicit_backend_preference(monkeypatch):
    monkeypatch.setenv("SEEDSIGNER_SMARTCARD_BACKEND", "auto")

    called = {}

    def mock_create(card_filter=None):
        called["filter"] = card_filter
        return DummyConnector()

    monkeypatch.setattr(seedkeeper_utils.KeycardSatochipConnector, "create", mock_create)

    connector = seedkeeper_utils._init_card_connector(
        ["satochip"],
        backend_preference="keycard",
    )

    assert isinstance(connector, DummyConnector)
    assert called["filter"] == ["satochip"]


def test_keycard_connector_uses_default_pairing_password(monkeypatch):
    from seedsigner.helpers.keycard_connector import KeycardSatochipConnector

    monkeypatch.delenv("SEEDSIGNER_KEYCARD_PAIRING_PASSWORD", raising=False)

    created = {}

    class MockTransport:
        def connect(self):
            return None

        def disconnect(self):
            return None

    class MockInner:
        def __init__(self):
            self.transport = MockTransport()

        def select(self):
            return type("Info", (), {"instance_uid": b""})

    class MockConstants:
        class PairingMode:
            EPHEMERAL = 1

    MockConnectorCls = (MockInner, MockConstants)
    monkeypatch.setattr(
        "seedsigner.helpers.keycard_connector.get_keycard_class",
        lambda: MockConnectorCls,
    )

    connector = KeycardSatochipConnector.create(card_filter=["satochip"])
    created["pairing_password"] = connector._pairing_password

    assert created["pairing_password"] == KeycardSatochipConnector.DEFAULT_PAIRING_PASSWORD


def test_keycard_connector_env_var_overrides_default_pairing_password(monkeypatch):
    from seedsigner.helpers.keycard_connector import KeycardSatochipConnector

    monkeypatch.setenv("SEEDSIGNER_KEYCARD_PAIRING_PASSWORD", "custom-secret")

    created = {}

    class MockTransport:
        def connect(self):
            return None

        def disconnect(self):
            return None

    class MockInner:
        def __init__(self):
            self.transport = MockTransport()

        def select(self):
            return type("Info", (), {"instance_uid": b""})

    class MockConstants:
        class PairingMode:
            EPHEMERAL = 1

    monkeypatch.setattr(
        "seedsigner.helpers.keycard_connector.get_keycard_class",
        lambda: (MockInner, MockConstants),
    )

    connector = KeycardSatochipConnector.create(card_filter=["satochip"])
    created["pairing_password"] = connector._pairing_password

    assert created["pairing_password"] == "custom-secret"


def test_keycard_card_setup_normalizes_puk_for_init(monkeypatch):
    from seedsigner.helpers.keycard_connector import KeycardSatochipConnector

    captured = {}

    class MockTransport:
        def connect(self):
            return None

        def disconnect(self):
            return None

    class MockInner:
        def __init__(self):
            self.transport = MockTransport()

        def select(self):
            return type("Info", (), {"instance_uid": b""})

        def init(self, pin, puk, pairing_secret):
            captured["pin"] = pin
            captured["puk"] = puk
            captured["pairing_secret"] = pairing_secret

    class MockConstants:
        class PairingMode:
            EPHEMERAL = 1

    monkeypatch.setattr(
        "seedsigner.helpers.keycard_connector.get_keycard_class",
        lambda: (MockInner, MockConstants),
    )

    connector = KeycardSatochipConnector.create(card_filter=["satochip"])
    response, sw1, sw2 = connector.card_setup(
        5,
        1,
        list(b"123456"),
        list(range(16)),
        1,
        1,
        list(range(16)),
        list(range(16)),
        32,
        0,
        1,
        1,
        1,
    )

    assert (response, sw1, sw2) == ([], 0x90, 0x00)
    assert captured["pin"] == "123456"
    assert len(captured["puk"]) == 12
    assert captured["puk"].isdigit()


def test_show_incorrect_pin_warning_uses_attempts_from_status_word():
    class FakeParent:
        def __init__(self):
            self.calls = []

        def run_screen(self, _screen, **kwargs):
            self.calls.append(kwargs)
            return 0

    parent = FakeParent()

    seedkeeper_utils.show_incorrect_pin_warning(parent, sw1=0x63, sw2=0xC3)

    assert len(parent.calls) == 1
    assert parent.calls[0]["title"] == "Incorrect PIN"
    assert "3 attempts remaining" in parent.calls[0]["text"]


def test_get_pin_attempts_left_reads_connector_status_when_sw_missing():
    class FakeConnector:
        def card_get_status(self):
            return ([], 0x90, 0x00, {"PIN0_remaining_tries": 2})

    attempts = seedkeeper_utils.get_pin_attempts_left(connector=FakeConnector())
    assert attempts == 2


def test_keycard_status_uses_master_key_as_seeded_signal(monkeypatch):
    from seedsigner.helpers.keycard_connector import KeycardSatochipConnector

    class MockTransport:
        def connect(self):
            return None

        def disconnect(self):
            return None

    class MockInner:
        is_initialized = True

        def __init__(self):
            self.transport = MockTransport()
            self.status = SimpleNamespace(
                pin_retry_count=3, puk_retry_count=5, has_master_key=True
            )
            self.get_key_path = "m"

        def select(self):
            return type("Info", (), {"instance_uid": b""})

        def pair(self, _pairing_password):
            return (0, b"k" * 32)

        def open_secure_channel(self):
            return None

    class MockConstants:
        class PairingMode:
            EPHEMERAL = 1

    monkeypatch.setattr(
        "seedsigner.helpers.keycard_connector.get_keycard_class",
        lambda: (MockInner, MockConstants),
    )

    connector = KeycardSatochipConnector.create(card_filter=["satochip"])
    _resp, sw1, sw2, status = connector.card_get_status()

    assert (sw1, sw2) == (0x90, 0x00)
    assert status["key_initialized"] is True
    assert status["is_seeded"] is True


def test_keycard_status_uses_select_key_uid_as_seeded_signal(monkeypatch):
    from seedsigner.helpers.keycard_connector import KeycardSatochipConnector

    class MockTransport:
        def connect(self):
            return None

        def disconnect(self):
            return None

    class MockInner:
        is_initialized = True

        def __init__(self):
            self.transport = MockTransport()
            self.status = SimpleNamespace(
                pin_retry_count=3, puk_retry_count=5, has_master_key=False
            )
            self.get_key_path = "m"

        def select(self):
            return type(
                "Info",
                (),
                {
                    "instance_uid": b"",
                    "key_uid": b"\x01" * 32,
                },
            )

        def pair(self, _pairing_password):
            return (0, b"k" * 32)

        def open_secure_channel(self):
            return None

    class MockConstants:
        class PairingMode:
            EPHEMERAL = 1

    monkeypatch.setattr(
        "seedsigner.helpers.keycard_connector.get_keycard_class",
        lambda: (MockInner, MockConstants),
    )

    connector = KeycardSatochipConnector.create(card_filter=["satochip"])
    _resp, sw1, sw2, status = connector.card_get_status()

    assert (sw1, sw2) == (0x90, 0x00)
    assert status["key_initialized"] is True
    assert status["is_seeded"] is True


def test_keycard_import_seed_falls_back_to_extended_ecc_on_6985(monkeypatch):
    from seedsigner.helpers.keycard_connector import KeycardSatochipConnector

    class MockTransport:
        def connect(self):
            return None

        def disconnect(self):
            return None

    class MockInner:
        is_initialized = True

        def __init__(self):
            self.transport = MockTransport()
            self.status = SimpleNamespace(
                pin_retry_count=3, puk_retry_count=5, has_master_key=False
            )
            self.get_key_path = "m"
            self.load_calls = []

        def select(self):
            return type("Info", (), {"instance_uid": b""})

        def pair(self, _pairing_password):
            return (0, b"k" * 32)

        def open_secure_channel(self):
            return None

        def verify_pin(self, _pin_text):
            return True

        def remove_key(self):
            return None

        def load_key(self, key_type, **kwargs):
            self.load_calls.append((key_type, kwargs))

            class SwError(Exception):
                def __init__(self, sw):
                    super().__init__(f"SW={sw:04X}")
                    self.sw = sw

            # Simulate firmware rejecting BIP39 seed import but accepting
            # EXTENDED_ECC import of root key + chain code.
            if key_type == MockConstants.LoadKeyType.BIP39_SEED:
                raise SwError(0x6985)
            return b""

    class MockConstants:
        class PairingMode:
            EPHEMERAL = 1

        class LoadKeyType:
            BIP39_SEED = 3
            EXTENDED_ECC = 2

    monkeypatch.setattr(
        "seedsigner.helpers.keycard_connector.get_keycard_class",
        lambda: (MockInner, MockConstants),
    )

    connector = KeycardSatochipConnector.create(card_filter=["satochip"])
    connector.pin = list(b"123456")
    _resp, sw1, sw2 = connector.card_bip32_import_seed(b"\x01" * 64)

    assert (sw1, sw2) == (0x90, 0x00)
    assert connector._card.load_calls[0][0] == MockConstants.LoadKeyType.BIP39_SEED
    assert connector._card.load_calls[1][0] == MockConstants.LoadKeyType.BIP39_SEED
    assert connector._card.load_calls[2][0] == MockConstants.LoadKeyType.EXTENDED_ECC
    # The public key must NOT be supplied: the applet stores a provided point verbatim,
    # after which hardened derivations still match but non-hardened ones do not (they need
    # the parent public key for serP). Omitting it lets the applet derive the point from
    # the private key; see TestKeycardSeedTypes in tests/test_jcardsim_card_seed_types.py.
    assert "public_key" not in connector._card.load_calls[2][1]
    assert len(connector._card.load_calls[2][1]["private_key"]) == 32
    assert len(connector._card.load_calls[2][1]["chain_code"]) == 32


def test_keycard_import_seed_remove_key_then_bip39_retry_succeeds(monkeypatch):
    from seedsigner.helpers.keycard_connector import KeycardSatochipConnector

    class MockTransport:
        def connect(self):
            return None

        def disconnect(self):
            return None

    class MockInner:
        is_initialized = True

        def __init__(self):
            self.transport = MockTransport()
            self.status = SimpleNamespace(
                pin_retry_count=3, puk_retry_count=5, has_master_key=False
            )
            self.get_key_path = "m"
            self.load_calls = []
            self.bip39_attempts = 0
            self.remove_calls = 0

        def select(self):
            return type("Info", (), {"instance_uid": b""})

        def pair(self, _pairing_password):
            return (0, b"k" * 32)

        def open_secure_channel(self):
            return None

        def verify_pin(self, _pin_text):
            return True

        def remove_key(self):
            self.remove_calls += 1
            return None

        def load_key(self, key_type, **kwargs):
            self.load_calls.append((key_type, kwargs))

            class SwError(Exception):
                def __init__(self, sw):
                    super().__init__(f"SW={sw:04X}")
                    self.sw = sw

            if key_type == MockConstants.LoadKeyType.BIP39_SEED:
                self.bip39_attempts += 1
                if self.bip39_attempts == 1:
                    raise SwError(0x6985)
            return b""

    class MockConstants:
        class PairingMode:
            EPHEMERAL = 1

        class LoadKeyType:
            BIP39_SEED = 3
            EXTENDED_ECC = 2

    monkeypatch.setattr(
        "seedsigner.helpers.keycard_connector.get_keycard_class",
        lambda: (MockInner, MockConstants),
    )

    connector = KeycardSatochipConnector.create(card_filter=["satochip"])
    connector.pin = list(b"123456")
    _resp, sw1, sw2 = connector.card_bip32_import_seed(b"\x01" * 64)

    assert (sw1, sw2) == (0x90, 0x00)
    assert connector._card.remove_calls == 1
    assert connector._card.bip39_attempts == 2


def test_keycard_import_seed_does_not_reverify_pin_when_already_verified(monkeypatch):
    from seedsigner.helpers.keycard_connector import KeycardSatochipConnector

    class MockTransport:
        def connect(self):
            return None

        def disconnect(self):
            return None

    class MockInner:
        is_initialized = True

        def __init__(self):
            self.transport = MockTransport()
            self.status = SimpleNamespace(
                pin_retry_count=3, puk_retry_count=5, has_master_key=False
            )
            self.get_key_path = "m"
            self.is_pin_verified = False
            self.verify_calls = 0

        def select(self):
            return type("Info", (), {"instance_uid": b""})

        def pair(self, _pairing_password):
            return (0, b"k" * 32)

        def open_secure_channel(self):
            return None

        def verify_pin(self, _pin_text):
            self.verify_calls += 1
            self.is_pin_verified = True
            return True

        def load_key(self, _key_type, **_kwargs):
            return b""

    class MockConstants:
        class PairingMode:
            EPHEMERAL = 1

        class LoadKeyType:
            BIP39_SEED = 3
            EXTENDED_ECC = 2

    monkeypatch.setattr(
        "seedsigner.helpers.keycard_connector.get_keycard_class",
        lambda: (MockInner, MockConstants),
    )

    connector = KeycardSatochipConnector.create(card_filter=["satochip"])
    connector.pin = list(b"123456")

    # First verify during connection/login flow.
    _resp, sw1, sw2 = connector.card_verify_PIN()
    assert (sw1, sw2) == (0x90, 0x00)

    # Import should not send a second VERIFY PIN APDU when session is already verified.
    _resp, sw1, sw2 = connector.card_bip32_import_seed(b"\x02" * 64)
    assert (sw1, sw2) == (0x90, 0x00)
    assert connector._card.verify_calls == 1


def test_keycard_import_seed_returns_sw_when_extended_fallback_fails(monkeypatch):
    from seedsigner.helpers.keycard_connector import KeycardSatochipConnector

    class MockTransport:
        def connect(self):
            return None

        def disconnect(self):
            return None

    class MockInner:
        is_initialized = True

        def __init__(self):
            self.transport = MockTransport()
            self.status = SimpleNamespace(
                pin_retry_count=3, puk_retry_count=5, has_master_key=False
            )
            self.get_key_path = "m"

        def select(self):
            return type("Info", (), {"instance_uid": b""})

        def pair(self, _pairing_password):
            return (0, b"k" * 32)

        def open_secure_channel(self):
            return None

        def verify_pin(self, _pin_text):
            return True

        def remove_key(self):
            return None

        def load_key(self, key_type, **_kwargs):
            class SwError(Exception):
                def __init__(self, sw):
                    super().__init__(f"SW={sw:04X}")
                    self.sw = sw

            # Force both BIP39 attempts and EXTENDED_ECC fallback to fail.
            if key_type == MockConstants.LoadKeyType.BIP39_SEED:
                raise SwError(0x6985)
            raise SwError(0x6985)

    class MockConstants:
        class PairingMode:
            EPHEMERAL = 1

        class LoadKeyType:
            BIP39_SEED = 3
            EXTENDED_ECC = 2

    monkeypatch.setattr(
        "seedsigner.helpers.keycard_connector.get_keycard_class",
        lambda: (MockInner, MockConstants),
    )

    connector = KeycardSatochipConnector.create(card_filter=["satochip"])
    connector.pin = list(b"123456")
    _resp, sw1, sw2 = connector.card_bip32_import_seed(b"\x01" * 64)

    assert (sw1, sw2) == (0x69, 0x85)


def _make_ndef_mock_connector(monkeypatch, *, get_exc=None, store_exc=None):
    """Keycard adapter wired to a fake card exposing the NDEF data slot."""
    from seedsigner.helpers.keycard_connector import KeycardSatochipConnector

    class MockTransport:
        def connect(self):
            return None

        def disconnect(self):
            return None

    class MockInner:
        is_initialized = True
        is_pin_verified = True

        def __init__(self):
            self.transport = MockTransport()
            self.stored = {}

        def select(self):
            return type("Info", (), {"instance_uid": b""})

        def pair(self, _pairing_password):
            return (0, b"k" * 32)

        def open_secure_channel(self):
            return None

        def get_data(self, slot=None):
            if get_exc is not None:
                raise get_exc
            return self.stored.get(slot, b"")

        def store_data(self, data, slot=None):
            if store_exc is not None:
                raise store_exc
            self.stored[slot] = bytes(data)

    class MockConstants:
        class StorageSlot:
            PUBLIC = 0x00
            NDEF = 0x01

    monkeypatch.setattr(
        "seedsigner.helpers.keycard_connector.get_keycard_class",
        lambda: (MockInner, MockConstants),
    )

    connector = KeycardSatochipConnector.create(card_filter=["satochip"])
    connector.set_pin(0, list(b"123456"))
    return connector


def test_keycard_ndef_set_get_roundtrip(monkeypatch):
    """card_set_ndef stores into the Keycard NDEF slot; card_get_ndef reads it
    back; return shapes mirror pysatochip so the NDEF views work unchanged."""
    connector = _make_ndef_mock_connector(monkeypatch)

    ndef_bytes = bytes.fromhex("0003D00000")  # empty NDEF record, 2-byte length prefix
    _resp, sw1, sw2 = connector.card_set_ndef(ndef_bytes)
    assert (sw1, sw2) == (0x90, 0x00)
    # Stored in the NDEF slot (0x01), not the PUBLIC slot
    assert connector._card.stored == {0x01: ndef_bytes}

    _resp, sw1, sw2, readback = connector.card_get_ndef()
    assert (sw1, sw2) == (0x90, 0x00)
    assert readback == ndef_bytes

    _resp, sw1, sw2, policy, readback_v2 = connector.card_get_ndef_v2()
    assert (sw1, sw2) == (0x90, 0x00)
    assert policy == 0x01
    assert readback_v2 == ndef_bytes


def test_keycard_ndef_get_surfaces_real_sw(monkeypatch):
    """A card error must come back as its real status word, not an exception."""

    class SWError(Exception):
        def __init__(self):
            super().__init__("APDU failed")
            self.status_word = 0x6A82

    connector = _make_ndef_mock_connector(monkeypatch, get_exc=SWError())
    _resp, sw1, sw2, readback = connector.card_get_ndef()
    assert (sw1, sw2) == (0x6A, 0x82)
    assert readback == b""


def test_keycard_ndef_set_surfaces_real_sw(monkeypatch):
    class SWError(Exception):
        def __init__(self):
            super().__init__("APDU failed")
            self.status_word = 0x6985

    connector = _make_ndef_mock_connector(monkeypatch, store_exc=SWError())
    _resp, sw1, sw2 = connector.card_set_ndef(bytes.fromhex("0003D00000"))
    assert (sw1, sw2) == (0x69, 0x85)
