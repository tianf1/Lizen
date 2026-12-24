#!/usr/bin/env python3
"""One-command real E2E runner for all Lizen language SDKs.

Python 3.9+, standard library only. Starts an isolated real ``lizen-server``
with a temporary SQLite database, bootstraps admin login + TOTP 2FA via plain
``urllib``, creates a hybrid WebSocket-mode app and minted license keys, then
runs ABI parity, unit tests, Python E2E, the C11 example, the C++17 E2E binary,
and (when installed) ``dotnet test`` for the C# SDK. All child processes and
temporary files are reclaimed in ``finally``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import platform
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

sys.dont_write_bytecode = True
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")

ROOT = Path(__file__).resolve().parents[1]
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "AdminPass!234"

# Make sure cargo from the default rustup install is visible to child processes.
CARGO_BIN = str(Path.home() / ".cargo" / "bin")
if Path(CARGO_BIN).is_dir():
    os.environ["PATH"] = CARGO_BIN + os.pathsep + os.environ.get("PATH", "")


def log(message: str) -> None:
    print(message, flush=True)


def library_filename() -> str:
    if sys.platform == "darwin":
        return "liblizen_sdk_core.dylib"
    if os.name == "nt":
        return "lizen_sdk_core.dll"
    return "liblizen_sdk_core.so"


def binary_filename(base: str) -> str:
    return base + ".exe" if os.name == "nt" else base


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def display_command(cmd: List[str]) -> str:
    return " ".join(shlex.quote(part) for part in cmd)


def run_command(cmd: List[str], env: Optional[Dict[str, str]] = None, cwd: Path = ROOT) -> int:
    log("$ " + display_command(cmd))
    completed = subprocess.run(cmd, cwd=str(cwd), env=env)
    return int(completed.returncode)


def run_checked(cmd: List[str], env: Optional[Dict[str, str]] = None, cwd: Path = ROOT) -> None:
    code = run_command(cmd, env=env, cwd=cwd)
    if code != 0:
        raise RuntimeError("command failed with exit code {}: {}".format(code, display_command(cmd)))


def http_json(
    method: str,
    url: str,
    body: Optional[Dict[str, Any]] = None,
    token: Optional[str] = None,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer {}".format(token)
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise RuntimeError(
            "HTTP {} {} failed: {}: {}".format(method, url, exc.code, detail)
        ) from exc


def totp_code(secret: str) -> str:
    """RFC 6238 TOTP (HMAC-SHA1, 30s step, 6 digits) using the standard library only."""

    normalized = secret.strip().replace(" ", "").replace("-", "").upper()
    padding = "=" * ((8 - len(normalized) % 8) % 8)
    key = base64.b32decode(normalized + padding, casefold=True)
    counter = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return "{:06d}".format(value % 1000000)


def wait_for_health(
    base_url: str, server: subprocess.Popen, log_path: Path, log_on_failure: bool = True
) -> None:
    deadline = time.time() + 30.0
    while time.time() < deadline:
        if server.poll() is not None:
            if log_on_failure:
                log("lizen-server exited early with code {}".format(server.returncode))
                log_tail(log_path)
            raise RuntimeError("lizen-server exited before becoming healthy")
        try:
            with urllib.request.urlopen(base_url + "/healthz", timeout=1.0) as response:
                if response.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    if log_on_failure:
        log_tail(log_path)
    raise RuntimeError("lizen-server did not become healthy within 30s")


def log_tail(path: Path) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    if not text:
        return
    lines = text.splitlines()
    log("---- lizen-server log (last 40 lines) ----")
    for line in lines[-40:]:
        log(line)


def select_msvc_link_library(target_debug: Path) -> Path:
    for name in ("lizen_sdk_core.dll.lib", "lizen_sdk_core.lib", "liblizen_sdk_core.a"):
        candidate = target_debug / name
        if candidate.is_file():
            return candidate
    return target_debug / "lizen_sdk_core.dll.lib"


def compile_c11_example(output: Path, env: Dict[str, str], target_debug: Path) -> None:
    include_dir = ROOT / "crates" / "lizen-sdk-core" / "include"
    source = ROOT / "sdks" / "cpp" / "examples" / "c_basic.c"
    msvc = shutil.which("cl") if os.name == "nt" else None
    if msvc:
        system_libs = [
            "ws2_32.lib",
            "bcrypt.lib",
            "userenv.lib",
            "advapi32.lib",
            "ntdll.lib",
            "crypt32.lib",
            "secur32.lib",
        ]
        command = [
            msvc,
            "/nologo",
            "/std:c11",
            "/W4",
            "/WX",
            "/D_CRT_SECURE_NO_WARNINGS",
            "/Fo:" + str(output.with_suffix(".obj")),
            "/I",
            str(include_dir),
            str(source),
            "/Fe:" + str(output),
            "/link",
            str(select_msvc_link_library(target_debug)),
        ] + system_libs
        run_checked(command, env=env)
        return
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cc:
        raise RuntimeError("no C compiler (cc/clang/gcc/cl) found on PATH")
    command = [
        cc,
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-I",
        str(include_dir),
        str(source),
        "-L",
        str(target_debug),
        "-llizen_sdk_core",
    ]
    if os.name == "nt":
        command += ["-lws2_32", "-lbcrypt", "-luserenv", "-ladvapi32", "-lntdll", "-lcrypt32", "-lsecur32"]
    else:
        command.append("-Wl,-rpath," + str(target_debug))
    command += ["-o", str(output)]
    run_checked(command, env=env)


def compile_cpp_example(output: Path, source: Path, env: Dict[str, str], target_debug: Path) -> None:
    cpp_include = ROOT / "sdks" / "cpp" / "include"
    core_include = ROOT / "crates" / "lizen-sdk-core" / "include"
    msvc = shutil.which("cl") if os.name == "nt" else None
    if msvc:
        system_libs = [
            "ws2_32.lib",
            "bcrypt.lib",
            "userenv.lib",
            "advapi32.lib",
            "ntdll.lib",
            "crypt32.lib",
            "secur32.lib",
        ]
        command = [
            msvc,
            "/nologo",
            "/std:c++17",
            "/EHsc",
            "/W4",
            "/WX",
            "/D_CRT_SECURE_NO_WARNINGS",
            "/Fo:" + str(output.with_suffix(".obj")),
            "/I",
            str(cpp_include),
            "/I",
            str(core_include),
            str(source),
            "/Fe:" + str(output),
            "/link",
            str(select_msvc_link_library(target_debug)),
        ] + system_libs
        run_checked(command, env=env)
        return
    cxx = shutil.which("c++") or shutil.which("clang++") or shutil.which("g++")
    if not cxx:
        raise RuntimeError("no C++ compiler (c++/clang++/g++/cl) found on PATH")
    command = [
        cxx,
        "-std=c++17",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-pthread",
        "-I",
        str(cpp_include),
        "-I",
        str(core_include),
        str(source),
        "-L",
        str(target_debug),
        "-llizen_sdk_core",
    ]
    if os.name == "nt":
        command += ["-lws2_32", "-lbcrypt", "-luserenv", "-ladvapi32", "-lntdll", "-lcrypt32", "-lsecur32"]
    else:
        command.append("-Wl,-rpath," + str(target_debug))
    command += ["-o", str(output)]
    run_checked(command, env=env)


def main() -> int:
    target_debug = ROOT / "target" / "debug"
    lizen_bin = target_debug / binary_filename("lizen")
    sdk_lib = target_debug / library_filename()

    if not lizen_bin.is_file() or not sdk_lib.is_file():
        log("[setup] native binaries missing; building lizen-server and lizen-sdk-core")
        cargo = shutil.which("cargo")
        if not cargo:
            raise RuntimeError("cargo not found on PATH; cannot build native binaries")
        run_checked([cargo, "build", "-p", "lizen-server", "-p", "lizen-sdk-core"])
    if not lizen_bin.is_file() or not sdk_lib.is_file():
        raise RuntimeError(
            "native binaries not found after build: {} / {}".format(lizen_bin, sdk_lib)
        )
    log("[setup] lizen binary: {}".format(lizen_bin))
    log("[setup] sdk core lib: {}".format(sdk_lib))

    temp_dir = Path(tempfile.mkdtemp(prefix="lizen-t08-e2e-"))
    db_path = temp_dir / "lizen.sqlite"
    env_path = temp_dir / "lizen.env"
    server_log = temp_dir / "server.log"
    if os.name == "nt":
        db_url = "sqlite:{}?mode=rwc".format(db_path.as_posix())
    else:
        db_url = "sqlite://{}?mode=rwc".format(db_path)
    server: Optional[subprocess.Popen] = None
    server_log_handle = None
    exit_code = 0
    try:
        log("[setup] temp dir: {}".format(temp_dir))
        init_env = os.environ.copy()
        init_env["LIZEN_INIT_PASSWORD"] = ADMIN_PASSWORD
        log("$ lizen init --email {} --password <redacted via LIZEN_INIT_PASSWORD> --database-url {} --write-env {}".format(
            ADMIN_EMAIL, db_url, env_path))
        init = subprocess.run(
            [
                str(lizen_bin),
                "init",
                "--database-url",
                db_url,
                "--email",
                ADMIN_EMAIL,
                "--write-env",
                str(env_path),
            ],
            cwd=str(temp_dir),
            env=init_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if init.returncode != 0:
            log(init.stdout or "")
            raise RuntimeError("lizen init failed with exit code {}".format(init.returncode))
        log(init.stdout.strip())
        master_key = ""
        for line in env_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("LIZEN_MASTER_KEY="):
                master_key = line.split("=", 1)[1]
                break
        if not master_key:
            raise RuntimeError("lizen init did not write LIZEN_MASTER_KEY")

        server_env = os.environ.copy()
        server_env.update(
            {
                "LIZEN_DATABASE_URL": db_url,
                "LIZEN_MASTER_KEY": master_key,
                "LIZEN_COOKIE_SECURE": "false",
                "NO_COLOR": "1",
            }
        )
        server_log_handle = open(str(server_log), "ab")
        base_url = ""
        for attempt in range(1, 6):
            port = find_free_port()
            base_url = "http://127.0.0.1:{}".format(port)
            server_env["LIZEN_BIND"] = "127.0.0.1:{}".format(port)
            server_command = [
                str(lizen_bin),
                "serve",
                "--database-url",
                db_url,
                "--bind",
                "127.0.0.1:{}".format(port),
                "--cookie-secure=false",
            ]
            log("$ {} serve --database-url {} --bind 127.0.0.1:{} --cookie-secure=false  # master key via LIZEN_MASTER_KEY".format(
                lizen_bin, db_url, port))
            server = subprocess.Popen(
                server_command,
                cwd=str(temp_dir),
                env=server_env,
                stdout=server_log_handle,
                stderr=subprocess.STDOUT,
            )
            log("[setup] server pid {} listening on {} (attempt {}/5)".format(
                server.pid, base_url, attempt))
            try:
                wait_for_health(base_url, server, server_log, log_on_failure=(attempt == 5))
                break
            except RuntimeError:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=3)
                else:
                    server.wait()
                if attempt == 5:
                    raise
                log("[setup] startup attempt {} failed; retrying with a new free port".format(
                    attempt))
        log("[setup] /healthz OK")

        # ---- Admin login + mandatory TOTP 2FA enrollment via stdlib urllib ----
        login = http_json(
            "POST",
            base_url + "/api/v1/admin/auth/login",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
        )
        if login.get("status") != "requires_2fa_enrollment":
            raise RuntimeError("unexpected admin login status: {}".format(login.get("status")))
        challenge = login["challenge_token"]
        totp_secret = login["totp_secret"]
        enroll = http_json(
            "POST",
            base_url + "/api/v1/admin/auth/2fa/enroll",
            {
                "challenge_token": challenge,
                "totp_secret": totp_secret,
                "code": totp_code(totp_secret),
            },
        )
        admin_token = enroll.get("session_token")
        if not isinstance(admin_token, str) or not admin_token:
            raise RuntimeError("admin 2FA enrollment did not return a session_token")
        log("[setup] admin login + RFC 6238 TOTP 2FA enrollment OK")

        app_response = http_json(
            "POST",
            base_url + "/api/v1/admin/apps",
            {
                "name": "T08 SDK E2E",
                "slug": "t08-sdk-e2e",
                "auth_mode": "hybrid",
                "heartbeat_mode": "websocket",
                "hwid_match_mode": "strict",
                "unbind_max_count": 0,
                "offline_lease_max_sec": 3600,
            },
            token=admin_token,
        )
        app = app_response.get("app")
        if not isinstance(app, dict):
            raise RuntimeError("create app response missing app object")
        app_id = app["id"]
        sign_pub_key = app["sign_pub_key"]
        kex_pub_key = app["kex_pub_key"]
        log("[setup] created app {} (hybrid, websocket, strict HWID)".format(app_id))

        keys_response = http_json(
            "POST",
            base_url + "/api/v1/admin/apps/{}/keys/batch".format(app_id),
            {
                "prefix": "T8",
                "quantity": 8,
                "kind": "usage_count",
                "grant_uses": 10,
                "plan_code": "quota",
                "max_devices": 1,
                "max_concurrent": 1,
            },
            token=admin_token,
        )
        plaintext_keys = keys_response.get("plaintext_keys")
        if not isinstance(plaintext_keys, list) or len(plaintext_keys) != 8:
            raise RuntimeError("expected 8 minted license keys")
        log("[setup] minted 8 test license keys (plan=quota, grant_uses=10)")

        child_env = os.environ.copy()
        child_env.update(
            {
                "LIZEN_SDK_CORE_LIB": str(sdk_lib),
                "LIZEN_BASE_URL": base_url,
                "LIZEN_APP_ID": app_id,
                "LIZEN_SIGN_PUB_KEY": sign_pub_key,
                "LIZEN_KEX_PUB_KEY": kex_pub_key,
                "LIZEN_ADMIN_BASE": base_url,
                "LIZEN_ADMIN_TOKEN": admin_token,
                "LIZEN_HWID_SUFFIX": "t08",
                "LIZEN_LICENSE_KEY": plaintext_keys[0],
                "LIZEN_CUSTOM_HWID": "t08-c-basic",
                "LIZEN_DEVICE_LABEL": "t08-c-basic",
                "LIZEN_LICENSE_KEY_CPP": plaintext_keys[1],
                "LIZEN_LICENSE_KEY_CPP_RECHARGE1": plaintext_keys[2],
                "LIZEN_LICENSE_KEY_CPP_RECHARGE2": plaintext_keys[3],
                "LIZEN_LICENSE_KEY_PY": plaintext_keys[4],
                "LIZEN_LICENSE_KEY_PY_RECHARGE1": plaintext_keys[5],
                "LIZEN_LICENSE_KEY_PY_RECHARGE2": plaintext_keys[6],
                "LIZEN_LICENSE_KEY_EXAMPLE": plaintext_keys[7],
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        )
        if os.name == "nt":
            child_env["PATH"] = str(target_debug) + os.pathsep + child_env.get("PATH", "")

        # ---- 1. ABI parity ----
        log("\n=== [1/6] ABI parity (verify_abi_parity.py) ===")
        run_checked([sys.executable, str(ROOT / "sdks" / "verify_abi_parity.py")], env=child_env)

        # ---- 2. Python offline unit tests ----
        log("\n=== [2/6] Python offline unit tests ===")
        run_checked(
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                "sdks/python/tests",
                "-p",
                "test_unit.py",
            ],
            env=child_env,
        )

        # ---- 3. Python real E2E ----
        log("\n=== [3/6] Python SDK real-server E2E ===")
        run_checked([sys.executable, str(ROOT / "sdks" / "python" / "tests" / "test_e2e.py")], env=child_env)

        # ---- 4. C11 example compile + run ----
        log("\n=== [4/6] C11 example compile (-Wall -Wextra -Werror) + real run ===")
        c_binary = temp_dir / binary_filename("c_basic")
        compile_c11_example(c_binary, child_env, target_debug)
        run_checked([str(c_binary)], env=child_env)

        # ---- 5. C++17 E2E compile + run ----
        log("\n=== [5/6] C++17 E2E compile (-Wall -Wextra -Werror) + real run ===")
        cpp_binary = temp_dir / binary_filename("cpp_e2e")
        compile_cpp_example(
            cpp_binary, ROOT / "sdks" / "cpp" / "tests" / "cpp_e2e.cpp", child_env, target_debug
        )
        run_checked([str(cpp_binary)], env=child_env)

        # Also compile and run the C++17 lifecycle example with strict warnings.
        example_binary = temp_dir / binary_filename("cpp_lifecycle")
        compile_cpp_example(
            example_binary,
            ROOT / "sdks" / "cpp" / "examples" / "cpp_lifecycle.cpp",
            child_env,
            target_debug,
        )
        example_env = child_env.copy()
        example_env.update(
            {
                "LIZEN_LICENSE_KEY": plaintext_keys[7],
                "LIZEN_CUSTOM_HWID": "t08-cpp-example",
                "LIZEN_DEVICE_LABEL": "t08-cpp-example",
                "LIZEN_WAIT_KICK_MS": "0",
            }
        )
        run_checked([str(example_binary)], env=example_env)

        # ---- 6. C# tests when dotnet is installed ----
        log("\n=== [6/6] C#/.NET 8 tests ===")
        dotnet = shutil.which("dotnet")
        if dotnet:
            run_checked(
                [
                    dotnet,
                    "test",
                    str(ROOT / "sdks" / "csharp" / "Lizen.Sdk.Tests" / "Lizen.Sdk.Tests.csproj"),
                ],
                env=child_env,
            )
        else:
            log("C# dotnet test skipped (dotnet CLI not installed on this host)")

        log("\nALL T08 E2E STAGES PASSED")
    except Exception as exc:
        exit_code = 1
        log("\nT08 E2E FAILED: {}: {}".format(type(exc).__name__, exc))
        log_tail(server_log)
    finally:
        if server is not None:
            if server.poll() is None:
                log("[teardown] terminating lizen-server pid {}".format(server.pid))
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
            log("[teardown] lizen-server exit code: {}".format(server.poll()))
        if server_log_handle is not None:
            server_log_handle.close()
        shutil.rmtree(str(temp_dir), ignore_errors=True)
        for _ in range(5):
            if not temp_dir.exists():
                break
            time.sleep(0.2)
            shutil.rmtree(str(temp_dir), ignore_errors=True)
        if temp_dir.exists():
            log("[teardown] WARNING: temp dir still exists: {}".format(temp_dir))
            exit_code = 1
        else:
            log("[teardown] temp dir removed: {}".format(temp_dir))
        log("[teardown] platform={} python={} no residual server or temp files".format(
            platform.system(), platform.python_version()))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
