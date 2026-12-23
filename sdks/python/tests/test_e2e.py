#!/usr/bin/env python3
"""Full-lifecycle Python SDK E2E against a real ``lizen-server``.

Environment variables (provided by ``sdks/run_e2e.py``):

``LIZEN_BASE_URL``, ``LIZEN_APP_ID``, ``LIZEN_SIGN_PUB_KEY``,
``LIZEN_KEX_PUB_KEY``, ``LIZEN_LICENSE_KEY_PY``,
``LIZEN_LICENSE_KEY_PY_RECHARGE1``, ``LIZEN_LICENSE_KEY_PY_RECHARGE2``,
``LIZEN_ADMIN_BASE``, ``LIZEN_ADMIN_TOKEN``.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lizen import (  # noqa: E402
    ClockRollbackError,
    HwidMismatchError,
    LizenClient,
    LizenConfig,
    LizenError,
    LizenStatus,
    NoSessionError,
)


def require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError("missing required environment variable {}".format(name))
    return value


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def step(name: str) -> None:
    print("[PASS] {}".format(name))


def admin_kick(base: str, token: str, app_id: str, session_id: str) -> None:
    url = "{}/api/v1/admin/apps/{}/sessions/{}/kick".format(
        base.rstrip("/"), app_id, session_id
    )
    request = urllib.request.Request(
        url,
        data=b"",
        method="POST",
        headers={"Authorization": "Bearer {}".format(token)},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            body = response.read().decode("utf-8")
            check(response.status == 200, "kick endpoint returned HTTP {}".format(response.status))
            payload = json.loads(body)
            check(payload.get("kicked") is True, "kick endpoint did not report kicked=true")
    except urllib.error.HTTPError as exc:
        raise AssertionError(
            "kick endpoint failed: HTTP {}: {}".format(exc.code, exc.read().decode("utf-8", "replace"))
        )


def main() -> int:
    base_url = require_env("LIZEN_BASE_URL")
    app_id = require_env("LIZEN_APP_ID")
    sign_pub_key = require_env("LIZEN_SIGN_PUB_KEY")
    kex_pub_key = require_env("LIZEN_KEX_PUB_KEY")
    license_lifecycle = require_env("LIZEN_LICENSE_KEY_PY")
    license_recharge1 = require_env("LIZEN_LICENSE_KEY_PY_RECHARGE1")
    license_recharge2 = require_env("LIZEN_LICENSE_KEY_PY_RECHARGE2")
    admin_base = os.environ.get("LIZEN_ADMIN_BASE", base_url)
    admin_token = require_env("LIZEN_ADMIN_TOKEN")
    device_suffix = os.environ.get("LIZEN_HWID_SUFFIX", "py")
    run_tag = "{}-{}".format(os.getpid(), int(time.time() * 1000) % 1000000)

    check(LizenClient.protocol_version() == 1, "protocol version must be 1")
    sdk_version = LizenClient.sdk_version()
    check(sdk_version.startswith("lizen-sdk-core/"), "unexpected sdk_version {}".format(sdk_version))
    step("protocol_version=1, sdk_version={}".format(sdk_version))

    def make_config(device: str) -> LizenConfig:
        return LizenConfig(
            base_url=base_url,
            app_id=app_id,
            sign_pub_key=sign_pub_key,
            kex_pub_key=kex_pub_key,
            timeout_ms=30000,
            device_label="t08-python-e2e",
            custom_hwid_factors={"device": device},
        )

    client = LizenClient(make_config("{}-device-a".format(device_suffix)))
    with client:
        factors = client.collect_hwid_json()
        check(isinstance(factors, dict) and len(factors) > 0, "HWID factors must be non-empty")
        step("collect_hwid_json returned {} hashed factors".format(len(factors)))

        activation: Dict[str, Any] = client.activate_key(
            license_lifecycle, allow_rebind=False, request_offline_lease=True
        )
        check(activation.get("rotation_seq") == 0, "activation rotation_seq must be 0")
        check(bool(activation.get("session_id")), "activation must return session_id")
        entitlement = activation.get("entitlement")
        check(isinstance(entitlement, dict), "activation must include entitlement payload")
        check(entitlement.get("plan_code") == "quota", "plan_code must be quota")
        check(entitlement.get("status") == "active", "entitlement status must be active")
        check(entitlement.get("remaining_uses") == 10, "remaining_uses must be 10")
        check("expires_at_ms" in entitlement, "entitlement must expose expires_at_ms")
        offline_lease = activation.get("offline_lease")
        check(isinstance(offline_lease, str) and bool(offline_lease), "offline_lease missing")
        session_id = activation["session_id"]
        step(
            "activate_key -> plan={} status={} remaining_uses={} offline_lease={} bytes".format(
                entitlement["plan_code"],
                entitlement["status"],
                entitlement["remaining_uses"],
                len(offline_lease),
            )
        )

        first_hb = client.heartbeat()
        check(first_hb.get("rotation_seq") == 1, "first heartbeat rotation_seq must be 1")
        second_hb = client.heartbeat()
        check(second_hb.get("rotation_seq") == 2, "second heartbeat rotation_seq must be 2")
        check(isinstance(second_hb.get("session_token"), str), "heartbeat must rotate session_token")
        step("heartbeat x2 rotated rotation_seq 0 -> 1 -> 2")

        consumed = client.consume_usage(2, request_id="py-e2e-consume-{}".format(run_tag))
        check(consumed.get("remaining_uses") == 8, "remaining_uses must be 8 after consuming 2")
        step("consume_usage(2) -> remaining_uses=8")

        events = []
        kick_event = threading.Event()

        def on_push(event: Dict[str, Any]) -> None:
            events.append(event)
            if event.get("command") == "kick":
                kick_event.set()

        client.ws_connect(on_push)
        check(client._ws_callback is not None, "callback must be strongly referenced")
        kick_started = time.monotonic()
        admin_kick(admin_base, admin_token, app_id, session_id)
        got_kick = kick_event.wait(0.5)
        elapsed = time.monotonic() - kick_started
        check(got_kick, "WebSocket kick callback did not fire within 500ms")
        check(elapsed < 0.5, "WebSocket kick callback exceeded 500ms: {:.3f}s".format(elapsed))
        check(len(events) >= 1, "no push event recorded")
        event = events[-1]
        check(event.get("type") == "push", "event type must be push")
        check(event.get("command") == "kick", "event command must be kick")
        check(event.get("app_id") == app_id, "event app_id mismatch")
        check(event.get("session_id") == session_id, "event session_id mismatch")
        step("WebSocket kick callback fired in {:.1f}ms (<500ms)".format(elapsed * 1000.0))

        try:
            client.heartbeat()
            raise AssertionError("heartbeat after kick must fail")
        except NoSessionError as exc:
            check(exc.status == LizenStatus.LIZEN_ERR_NO_SESSION, "status must be -11")
            check(exc.code == "NO_SESSION", "code must be NO_SESSION")
        step("post-kick heartbeat -> NoSessionError(-11, NO_SESSION)")

        client.ws_disconnect()
        check(client._ws_callback is None, "callback strong ref must be cleared after disconnect")
        client.ws_disconnect()  # idempotent
        check(not client._callback_errors, "callback errors: {!r}".format(client._callback_errors))
        step("ws_disconnect returned after join; callback refs released; idempotent")

        verified = client.verify_offline_lease(offline_lease, 0, 60)
        check(verified.get("payload", {}).get("app_id") == app_id, "lease app_id mismatch")
        check(verified.get("hwid_match", {}).get("matched") is True, "lease HWID must match")
        step("verify_offline_lease ok (HWID matched)")

        high_water = int(time.time()) + 600
        try:
            client.verify_offline_lease(offline_lease, high_water, 60)
            raise AssertionError("clock rollback must be rejected")
        except ClockRollbackError as exc:
            check(exc.status == LizenStatus.LIZEN_ERR_CLOCK_ROLLBACK, "status must be -10")
            check(exc.code == "CLOCK_ROLLBACK", "code must be CLOCK_ROLLBACK")
        step("verify_offline_lease rollback -> ClockRollbackError(-10, CLOCK_ROLLBACK)")

        with LizenClient(make_config("{}-device-b".format(device_suffix))) as other:
            try:
                other.verify_offline_lease(offline_lease, 0, 60)
                raise AssertionError("human device mismatch must be rejected")
            except HwidMismatchError as exc:
                check(exc.status == LizenStatus.LIZEN_ERR_HWID_MISMATCH, "status must be -9")
                check(exc.code == "HWID_MISMATCH", "code must be HWID_MISMATCH")
            step("verify_offline_lease on other device -> HwidMismatchError(-9, HWID_MISMATCH)")

        username = "py-e2e-{}".format(run_tag)
        password = "CorrectPass!123"
        registered = client.register_account(username, "py-e2e@example.com", password)
        subject_id = registered.get("id")
        check(isinstance(subject_id, str) and bool(subject_id), "register must return subject id")
        check(registered.get("username") == username, "registered username mismatch")
        step("register_account -> subject {}".format(subject_id))

        try:
            client.heartbeat()
            raise AssertionError("no session should exist before account login")
        except NoSessionError:
            pass

        recharge1 = client.recharge_key(
            license_recharge1, subject_id=subject_id, password=password
        )
        check(recharge1.get("subject", {}).get("id") == subject_id, "password recharge subject mismatch")
        step("recharge_key (password mode) ok")

        login = client.login_account(username, password, "quota", False, False)
        check(login.get("rotation_seq") == 0, "login rotation_seq must be 0")
        check(bool(login.get("session_id")), "login must return session_id")
        step("login_account -> session issued (rotation_seq=0)")

        recharge2 = client.recharge_key(license_recharge2)
        check(recharge2.get("subject", {}).get("id") == subject_id, "session recharge subject mismatch")
        step("recharge_key (session mode) ok")

        logout = client.logout()
        check(logout.get("logged_out") is True, "logout must return logged_out=true")
        try:
            client.heartbeat()
            raise AssertionError("heartbeat after logout must fail")
        except NoSessionError as exc:
            check(exc.status == LizenStatus.LIZEN_ERR_NO_SESSION, "status must be -11")
        step("logout ok; post-logout heartbeat -> NoSessionError(-11)")

        # Regression: close() must not deadlock while a WS callback thread is
        # about to invoke a normal business RPC on the same client.
        relogin = client.activate_key(license_lifecycle, allow_rebind=False, request_offline_lease=False)
        check(relogin.get("rotation_seq") == 0, "relogin rotation_seq must be 0")
        close_race_started = threading.Event()
        close_race_finished = threading.Event()

        def on_push_during_close(event: Dict[str, Any]) -> None:
            if event.get("command") == "kick":
                close_race_started.set()
                time.sleep(0.15)
                try:
                    client.collect_hwid_json()
                except LizenError:
                    pass
                close_race_finished.set()

        client.ws_connect(on_push_during_close)
        admin_kick(admin_base, admin_token, app_id, relogin["session_id"])
        check(close_race_started.wait(0.5), "close-race callback did not start within 500ms")
        close_errors = []

        def close_from_thread() -> None:
            try:
                client.close()
            except BaseException as exc:  # noqa: BLE001
                close_errors.append(exc)

        closer = threading.Thread(target=close_from_thread, name="lizen-close-race")
        closer.start()
        closer.join(2.0)
        check(not closer.is_alive(), "client.close() deadlocked with in-flight callback business call")
        check(not close_errors, "client.close() raised: {!r}".format(close_errors))
        check(close_race_finished.wait(1.0), "close-race callback did not finish")
        client.close()
        step("close() during callback business call completed without deadlock")

    check(client._handle is None, "context manager must release handle")
    client.close()
    client.close()
    step("context manager released handle; close() idempotent")
    print("Python SDK E2E PASSED")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print("Python SDK E2E FAILED: {}: {}".format(type(exc).__name__, exc), file=sys.stderr)
        sys.exit(1)
