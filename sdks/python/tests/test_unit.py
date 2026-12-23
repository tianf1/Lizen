"""Offline unit tests for the Lizen Python SDK (Python 3.9+, standard library only)."""

from __future__ import annotations

import base64
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import lizen  # noqa: E402
from lizen import _ffi, errors  # noqa: E402


def _fake_pubkey(seed: int) -> str:
    if seed == 1:
        # RFC 8032 Ed25519 test-vector public key (valid compressed point).
        return "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    if seed == 64:
        # RFC 7748 X25519 test-vector public key.
        return "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"
    raw = bytes((seed + index) % 256 for index in range(32))
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _valid_config_json(**overrides: object) -> str:
    values = {
        "base_url": "http://127.0.0.1:9",
        "app_id": "018f5e2a-7c3b-7f10-8a64-1f2b3c4d5e6f",
        "sign_pub_key": _fake_pubkey(1),
        "kex_pub_key": _fake_pubkey(64),
        "device_label": "unit-test",
        "custom_hwid_factors": {"device": "unit-device-a"},
    }
    values.update(overrides)
    return json.dumps(values)


class TestStatusCodes(unittest.TestCase):
    EXPECTED = {
        "LIZEN_OK": 0,
        "LIZEN_ERR_INVALID_ARG": -1,
        "LIZEN_ERR_NETWORK": -2,
        "LIZEN_ERR_TLS_PIN_MISMATCH": -3,
        "LIZEN_ERR_CRYPTO_VERIFY": -4,
        "LIZEN_ERR_SERVER": -5,
        "LIZEN_ERR_SESSION_KICKED": -6,
        "LIZEN_ERR_LEASE_INVALID": -7,
        "LIZEN_ERR_LEASE_EXPIRED": -8,
        "LIZEN_ERR_HWID_MISMATCH": -9,
        "LIZEN_ERR_CLOCK_ROLLBACK": -10,
        "LIZEN_ERR_NO_SESSION": -11,
        "LIZEN_ERR_INTERNAL_PANIC": -99,
    }

    def test_all_thirteen_status_names_and_values(self) -> None:
        self.assertEqual(len(errors.LizenStatus), 13)
        for name, value in self.EXPECTED.items():
            member = getattr(errors.LizenStatus, name)
            self.assertEqual(int(member), value, name)
            self.assertEqual(member.name, name)

    def test_status_to_exception_class_mapping(self) -> None:
        expected_classes = {
            errors.LizenStatus.LIZEN_ERR_INVALID_ARG: errors.InvalidArgumentError,
            errors.LizenStatus.LIZEN_ERR_NETWORK: errors.NetworkError,
            errors.LizenStatus.LIZEN_ERR_TLS_PIN_MISMATCH: errors.TlsPinMismatchError,
            errors.LizenStatus.LIZEN_ERR_CRYPTO_VERIFY: errors.CryptoVerifyError,
            errors.LizenStatus.LIZEN_ERR_SERVER: errors.ServerError,
            errors.LizenStatus.LIZEN_ERR_SESSION_KICKED: errors.SessionKickedError,
            errors.LizenStatus.LIZEN_ERR_LEASE_INVALID: errors.LeaseInvalidError,
            errors.LizenStatus.LIZEN_ERR_LEASE_EXPIRED: errors.LeaseExpiredError,
            errors.LizenStatus.LIZEN_ERR_HWID_MISMATCH: errors.HwidMismatchError,
            errors.LizenStatus.LIZEN_ERR_CLOCK_ROLLBACK: errors.ClockRollbackError,
            errors.LizenStatus.LIZEN_ERR_NO_SESSION: errors.NoSessionError,
            errors.LizenStatus.LIZEN_ERR_INTERNAL_PANIC: errors.InternalPanicError,
        }
        for status, cls in expected_classes.items():
            self.assertIs(errors.error_class_for_status(int(status)), cls)

    def test_error_from_json_fields(self) -> None:
        err = errors.error_from_json(
            -6,
            json.dumps({"status": -6, "code": "SESSION_KICKED", "message": "kicked by admin"}),
        )
        self.assertIsInstance(err, errors.SessionKickedError)
        self.assertEqual(err.status, errors.LizenStatus.LIZEN_ERR_SESSION_KICKED)
        self.assertEqual(err.code, "SESSION_KICKED")
        self.assertEqual(err.message, "kicked by admin")
        self.assertIn("SESSION_KICKED", str(err))
        plain = errors.error_from_json(-10, "")
        self.assertIsInstance(plain, errors.ClockRollbackError)
        self.assertEqual(plain.code, "LIZEN_ERR_CLOCK_ROLLBACK")


class TestConfigSerialization(unittest.TestCase):
    def test_to_json_round_trips_hostile_characters(self) -> None:
        cfg = lizen.LizenConfig(
            base_url="http://127.0.0.1:8080",
            app_id="018f5e2a-7c3b-7f10-8a64-1f2b3c4d5e6f",
            sign_pub_key=_fake_pubkey(1),
            kex_pub_key=_fake_pubkey(64),
            spki_pins=["sha256/abc", "00" * 32],
            timeout_ms=2500,
            device_label='quote" slash\\ newline\n tab\t control\x01 中文',
            custom_hwid_factors={"weird\"key\\": "line1\nline2\x1f"},
        )
        parsed = json.loads(cfg.to_json())
        self.assertEqual(parsed["device_label"], cfg.device_label)
        self.assertEqual(parsed["custom_hwid_factors"], cfg.custom_hwid_factors)
        self.assertEqual(parsed["spki_pins"], cfg.spki_pins)
        self.assertEqual(parsed["timeout_ms"], 2500)
        self.assertEqual(parsed["client_version"], "lizen-sdk-core/0.1.0")


class TestNativeBinding(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            _ffi.find_library()
        except OSError as exc:
            raise unittest.SkipTest("native lizen-sdk-core library unavailable: {}".format(exc))

    def test_versions(self) -> None:
        self.assertEqual(lizen.protocol_version(), 1)
        self.assertEqual(lizen.LizenClient.protocol_version(), 1)
        self.assertTrue(lizen.sdk_version().startswith("lizen-sdk-core/"))
        self.assertTrue(lizen.LizenClient.sdk_version().startswith("lizen-sdk-core/"))

    def test_missing_library_override_fails_closed(self) -> None:
        previous = os.environ.get("LIZEN_SDK_CORE_LIB")
        os.environ["LIZEN_SDK_CORE_LIB"] = "/definitely/missing/liblizen_sdk_core.dylib"
        try:
            with self.assertRaises(OSError):
                _ffi.find_library()
            with self.assertRaises(OSError):
                _ffi.load_library()
        finally:
            if previous is None:
                os.environ.pop("LIZEN_SDK_CORE_LIB", None)
            else:
                os.environ["LIZEN_SDK_CORE_LIB"] = previous

    def test_invalid_and_empty_config_raise_typed_error(self) -> None:
        for bad in ("{not-json", "", "   "):
            with self.assertRaises(errors.InvalidArgumentError) as ctx:
                lizen.LizenClient(bad)
            self.assertEqual(ctx.exception.status, errors.LizenStatus.LIZEN_ERR_INVALID_ARG)
            self.assertEqual(ctx.exception.code, "INVALID_ARG")

    def test_offline_hwid_and_context_manager_idempotent_release(self) -> None:
        cfg = lizen.LizenConfig(
            base_url="http://127.0.0.1:9",
            app_id="018f5e2a-7c3b-7f10-8a64-1f2b3c4d5e6f",
            sign_pub_key=_fake_pubkey(1),
            kex_pub_key=_fake_pubkey(64),
            device_label="unit-test",
            custom_hwid_factors={"device": "unit-device-a"},
        )
        with lizen.LizenClient(cfg) as client:
            self.assertIsNotNone(client._handle)
            factors = client.collect_hwid_json()
            self.assertIsInstance(factors, dict)
            self.assertGreater(len(factors), 0)
            self.assertTrue(any("device" in key or key.startswith("custom:") for key in factors))
        self.assertIsNone(client._handle)
        # Idempotent close and __del__ safety net.
        client.close()
        client.close()
        with self.assertRaises(errors.LizenError):
            client.collect_hwid_json()

    def test_invalid_business_arguments_return_typed_errors(self) -> None:
        with lizen.LizenClient(_valid_config_json()) as client:
            with self.assertRaises(errors.InvalidArgumentError) as ctx:
                client.recharge_key("LZN-TEST", subject_id="not-a-uuid", password="secret")
            self.assertEqual(ctx.exception.code, "INVALID_ARG")
            with self.assertRaises(ValueError):
                client.activate_key("soon\x00truncated")


if __name__ == "__main__":
    unittest.main(verbosity=2)
