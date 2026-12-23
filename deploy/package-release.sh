#!/usr/bin/env bash
# Build, package and end-to-end verify Lizen release artifacts.
#
# Outputs (in --out-dir, default /tmp/lizen-dist):
#   lizen-<version>-<target>.tar.gz       single server binary + deployment files
#   lizen-sdk-<version>-<target>.tar.gz   C ABI libraries + header + thin SDKs
#   SHA256SUMS.txt                        checksums of both archives
#   metrics-<target>.txt                  measured binary size and idle RSS
#
# All staging happens in a fresh mktemp directory that is removed on exit, so
# the Git working tree is never polluted with release artifacts.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="/tmp/lizen-dist"
TARGET=""
SKIP_WEB_INSTALL=0
SERVER_PID=""
STAGE_ROOT=""

usage() {
    cat <<'USAGE'
Usage: deploy/package-release.sh [options]

Options:
  --out-dir <dir>       Output directory (default: /tmp/lizen-dist)
  --target <triple>     Rust target triple (default: current rustc host)
  --skip-web-install    Reuse existing web/node_modules instead of running npm ci
  -h, --help            Show this help

Requirements: rustc/cargo, node/npm, python3, tar, gzip and either sha256sum or
shasum. Set CARGO_TARGET_DIR to redirect Cargo output if desired.
USAGE
}

log() { printf '[lizen-release] %s\n' "$*"; }
die() { printf '[lizen-release] ERROR: %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir)
            [[ $# -ge 2 ]] || die "--out-dir requires a path"
            OUT_DIR="$2"
            shift 2
            ;;
        --target)
            [[ $# -ge 2 ]] || die "--target requires a triple"
            TARGET="$2"
            shift 2
            ;;
        --skip-web-install)
            SKIP_WEB_INSTALL=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ -d "$HOME/.cargo/bin" ]]; then
    PATH="$HOME/.cargo/bin:$PATH"
    export PATH
fi

for tool in cargo rustc node npm python3 tar gzip; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool not found on PATH: $tool"
done

cleanup() {
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill -TERM "$SERVER_PID" 2>/dev/null || true
        sleep 1
        kill -KILL "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    if [[ -n "$STAGE_ROOT" && -d "$STAGE_ROOT" ]]; then
        rm -rf "$STAGE_ROOT"
    fi
}
trap cleanup EXIT INT TERM

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd -- "$OUT_DIR" && pwd)"

HOST_TARGET="$(rustc -vV | sed -n 's/^host: //p')"
[[ -n "$HOST_TARGET" ]] || die "could not determine host target triple from rustc -vV"
if [[ -z "$TARGET" ]]; then
    TARGET="$HOST_TARGET"
fi

VERSION="$(awk '
    /^\[workspace\.package\]/ { in_section = 1; next }
    /^\[/ { in_section = 0 }
    in_section && /^version[[:space:]]*=/ {
        gsub(/["[:space:]]/, "", $3);
        print $3;
        exit
    }
' "$ROOT/Cargo.toml")"
[[ -n "$VERSION" ]] || die "could not read workspace version from Cargo.toml"

# Select Cargo target directory/flags. Host builds use the plain target/release
# directory; cross-target builds use target/<triple>/release.
CARGO_TARGET_ARG=""
if [[ "$TARGET" != "$HOST_TARGET" ]]; then
    CARGO_TARGET_ARG="$TARGET"
    RELEASE_DIR="$ROOT/target/$TARGET/release"
else
    if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
        RELEASE_DIR="$CARGO_TARGET_DIR/release"
    else
        RELEASE_DIR="$ROOT/target/release"
    fi
fi

cargo_build() {
    # Usage: cargo_build <cargo build args...>
    if [[ -n "$CARGO_TARGET_ARG" ]]; then
        cargo build "$@" --target "$CARGO_TARGET_ARG"
    else
        cargo build "$@"
    fi
}

STAGE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/lizen-release-stage.XXXXXX")"
export COPYFILE_DISABLE=1

# ---------------------------------------------------------------------------
# 1. Build the embedded dashboard
# ---------------------------------------------------------------------------
log "building web dashboard (version $VERSION, target $TARGET)"
cd "$ROOT/web"
if [[ "$SKIP_WEB_INSTALL" -eq 0 ]]; then
    [[ -f package-lock.json ]] || die "web/package-lock.json is missing"
    npm ci --no-audit --no-fund
else
    [[ -d node_modules ]] || die "--skip-web-install requires existing web/node_modules"
fi
npm run build
[[ -f "$ROOT/web/dist/index.html" ]] || die "web/dist/index.html was not produced by npm run build"
log "web/dist/index.html ready"

# ---------------------------------------------------------------------------
# 2. Build release server (embedded UI) and SDK core libraries
# ---------------------------------------------------------------------------
cd "$ROOT"
log "building lizen-server --release --features embed-ui"
cargo_build --release --locked -p lizen-server --features embed-ui
log "building lizen-sdk-core --release"
cargo_build --release --locked -p lizen-sdk-core

BIN_NAME="lizen"
case "$TARGET" in
    *windows*) BIN_NAME="lizen.exe" ;;
esac
LIZEN_BINARY="$RELEASE_DIR/$BIN_NAME"
[[ -f "$LIZEN_BINARY" ]] || die "release binary not found: $LIZEN_BINARY"

SDK_LIBS=""
for candidate in \
    liblizen_sdk_core.a \
    liblizen_sdk_core.dylib \
    liblizen_sdk_core.so \
    lizen_sdk_core.dll \
    lizen_sdk_core.lib \
    lizen_sdk_core.dll.lib \
    liblizen_sdk_core.dll.a
do
    if [[ -f "$RELEASE_DIR/$candidate" ]]; then
        SDK_LIBS="$SDK_LIBS $candidate"
    fi
done
[[ -n "$SDK_LIBS" ]] || die "no SDK core library artifacts found in $RELEASE_DIR"

# ---------------------------------------------------------------------------
# 3. Stage and archive the server package
# ---------------------------------------------------------------------------
SERVER_NAME="lizen-$VERSION-$TARGET"
SERVER_PKG="$STAGE_ROOT/$SERVER_NAME"
mkdir -p "$SERVER_PKG/deploy"
cp "$LIZEN_BINARY" "$SERVER_PKG/$BIN_NAME"
chmod 0755 "$SERVER_PKG/$BIN_NAME"
cp "$ROOT/LICENSE" "$ROOT/README.md" "$ROOT/README.zh-CN.md" "$SERVER_PKG/"
cp "$ROOT/deploy/.env.example" "$ROOT/deploy/lizen.service" "$ROOT/deploy/nginx-baota.conf" \
   "$ROOT/deploy/install.sh" "$ROOT/deploy/README.md" "$SERVER_PKG/deploy/"
chmod 0755 "$SERVER_PKG/deploy/install.sh"

SERVER_ARCHIVE="$OUT_DIR/$SERVER_NAME.tar.gz"
log "packaging $SERVER_ARCHIVE"
tar -C "$STAGE_ROOT" -czf "$SERVER_ARCHIVE" "$SERVER_NAME"

# ---------------------------------------------------------------------------
# 4. Stage and archive the SDK package
# ---------------------------------------------------------------------------
SDK_NAME="lizen-sdk-$VERSION-$TARGET"
SDK_PKG="$STAGE_ROOT/$SDK_NAME"
mkdir -p "$SDK_PKG/include"
for lib_name in $SDK_LIBS; do
    cp "$RELEASE_DIR/$lib_name" "$SDK_PKG/$lib_name"
done
cp "$ROOT/crates/lizen-sdk-core/include/lizen_core.h" "$SDK_PKG/include/lizen_core.h"
cp "$ROOT/LICENSE" "$SDK_PKG/LICENSE"
tar -C "$ROOT" \
    --exclude='__pycache__' \
    --exclude='*.pyc' \
    --exclude='*.egg-info' \
    --exclude='sdks/csharp/Lizen.Sdk/bin' \
    --exclude='sdks/csharp/Lizen.Sdk/obj' \
    --exclude='sdks/csharp/Lizen.Sdk.Tests/bin' \
    --exclude='sdks/csharp/Lizen.Sdk.Tests/obj' \
    --exclude='sdks/cpp/build' \
    --exclude='sdks/python/build' \
    --exclude='sdks/python/dist' \
    -cf - sdks | tar -C "$SDK_PKG" -xf -

SDK_ARCHIVE="$OUT_DIR/$SDK_NAME.tar.gz"
log "packaging $SDK_ARCHIVE"
tar -C "$STAGE_ROOT" -czf "$SDK_ARCHIVE" "$SDK_NAME"

# ---------------------------------------------------------------------------
# 5. Checksums (SHA-256, macOS shasum or GNU sha256sum)
# ---------------------------------------------------------------------------
log "generating SHA256SUMS.txt"
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$OUT_DIR" && sha256sum "$SERVER_NAME.tar.gz" "$SDK_NAME.tar.gz" > SHA256SUMS.txt)
elif command -v shasum >/dev/null 2>&1; then
    (cd "$OUT_DIR" && shasum -a 256 "$SERVER_NAME.tar.gz" "$SDK_NAME.tar.gz" > SHA256SUMS.txt)
else
    die "neither sha256sum nor shasum is available"
fi
cat "$OUT_DIR/SHA256SUMS.txt"

# ---------------------------------------------------------------------------
# 6. End-to-end self-check of the packaged single binary
# ---------------------------------------------------------------------------
if [[ "$TARGET" != "$HOST_TARGET" ]]; then
    log "self-check skipped: target $TARGET cannot execute on host $HOST_TARGET"
    exit 0
fi

log "running packaged-binary self-check"
# Never inherit overrides that would mask the embedded UI or add previous keys.
unset LIZEN_UI_DIR || true
unset LIZEN_PREVIOUS_MASTER_KEYS || true
unset LIZEN_COOKIE_SECRET || true
unset LIZEN_CORS_ORIGINS || true
SELFCHECK_DIR="$STAGE_ROOT/selfcheck"
mkdir -p "$SELFCHECK_DIR/extract"
tar -C "$SELFCHECK_DIR/extract" -xzf "$SERVER_ARCHIVE"
PKG_BIN="$SELFCHECK_DIR/extract/$SERVER_NAME/$BIN_NAME"
[[ -x "$PKG_BIN" ]] || die "packaged binary is missing or not executable: $PKG_BIN"

PORT="$(python3 - <<'PY'
import socket
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
)"
[[ -n "$PORT" ]] || die "failed to pick a free TCP port"

# Native Windows builds run under Git Bash/MSYS2, where SELFCHECK_DIR is an
# MSYS virtual path such as /tmp/... that the native lizen.exe cannot open.
# Convert it to a Windows drive path (forward slashes) before building the
# SQLite URL; POSIX hosts keep the real path unchanged.
case "${OSTYPE:-}" in
    msys*|cygwin*)
        command -v cygpath >/dev/null 2>&1 || die "cygpath is required under MSYS2/Cygwin"
        SELFCHECK_DB_DIR="$(cygpath -m "$SELFCHECK_DIR")"
        ;;
    *)
        SELFCHECK_DB_DIR="$SELFCHECK_DIR"
        ;;
esac
DB_URL="sqlite://$SELFCHECK_DB_DIR/lizen.db?mode=rwc"
MASTER_KEY="$("$PKG_BIN" keygen)"
case "$MASTER_KEY" in
    *:*) ;;
    *) die "packaged binary keygen produced an unexpected key" ;;
esac

log "self-check: lizen init (temporary database, password via environment only)"
CHECK_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
if ! LIZEN_MASTER_KEY="$MASTER_KEY" \
     LIZEN_DATABASE_URL="$DB_URL" \
     LIZEN_INIT_PASSWORD="$CHECK_PASSWORD" \
     "$PKG_BIN" init --email "release-check@example.com" --workspace-slug "release-check" \
     > "$SELFCHECK_DIR/init.log" 2>&1; then
    cat "$SELFCHECK_DIR/init.log"
    die "packaged binary lizen init failed"
fi
unset CHECK_PASSWORD
cat "$SELFCHECK_DIR/init.log"

log "self-check: lizen doctor (assert embedded frontend)"
if ! DOCTOR_OUTPUT="$(LIZEN_MASTER_KEY="$MASTER_KEY" LIZEN_DATABASE_URL="$DB_URL" "$PKG_BIN" doctor 2>&1)"; then
    printf '%s\n' "$DOCTOR_OUTPUT"
    die "packaged binary lizen doctor failed"
fi
printf '%s\n' "$DOCTOR_OUTPUT"
printf '%s\n' "$DOCTOR_OUTPUT" | grep -q '\[OK\] frontend: embedded' \
    || die "lizen doctor did not report [OK] frontend: embedded"

log "self-check: starting packaged lizen serve on 127.0.0.1:$PORT"
LIZEN_MASTER_KEY="$MASTER_KEY" \
LIZEN_DATABASE_URL="$DB_URL" \
LIZEN_BIND="127.0.0.1:$PORT" \
LIZEN_TRUST_PROXY=false \
LIZEN_COOKIE_SECURE=false \
RUST_LOG=lizen_server=warn \
    "$PKG_BIN" serve --cookie-secure=false > "$SELFCHECK_DIR/server.log" 2>&1 &
SERVER_PID=$!

if ! python3 - "$PORT" <<'PY'
import sys
import time
import urllib.request

port = int(sys.argv[1])
url = "http://127.0.0.1:{}/healthz".format(port)
deadline = time.time() + 30.0
last_error = None
while time.time() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            if response.status == 200:
                sys.exit(0)
            last_error = "status {}".format(response.status)
    except Exception as error:  # noqa: BLE001 - probe loop
        last_error = error
    time.sleep(0.2)
sys.stderr.write("healthz did not become ready: {}\n".format(last_error))
sys.exit(1)
PY
then
    cat "$SELFCHECK_DIR/server.log"
    die "packaged binary did not become ready on /healthz"
fi

python3 - "$PORT" <<'PY'
import sys
import urllib.request

port = int(sys.argv[1])
base = "http://127.0.0.1:{}".format(port)
with urllib.request.urlopen(base + "/healthz", timeout=5) as response:
    health = response.status
    health_body = response.read().decode("utf-8", "replace")
assert health == 200, "healthz status {}: {}".format(health, health_body)

with urllib.request.urlopen(base + "/", timeout=5) as response:
    index_status = response.status
    index_body = response.read().decode("utf-8", "replace")
assert index_status == 200, "GET / status {}".format(index_status)
assert '<div id="root">' in index_body, "GET / did not return the embedded dashboard HTML"
print("[selfcheck] GET /healthz -> {} {}".format(health, health_body.strip()))
print("[selfcheck] GET / -> {} (contains <div id=\"root\">)".format(index_status))
PY

# Let startup allocations and page-cache transients settle so the reported
# number is steady-state idle RSS (not a peak measured during boot).
sleep 3
SIZE_BYTES="$(wc -c < "$PKG_BIN" | tr -d ' ')"
SIZE_MB="$(awk -v bytes="$SIZE_BYTES" 'BEGIN { printf "%.2f", bytes / 1048576 }')"
case "${OSTYPE:-}" in
    msys*|cygwin*)
        RSS_KB="$(powershell.exe -NoProfile -Command "(Get-Process -Id $SERVER_PID).WorkingSet64 / 1KB" 2>/dev/null | tr -d '\r' | awk '{ printf "%d", $1 }')"
        ;;
    *)
        # macOS sandboxes/containers may forbid /bin/ps; read RSS directly from
        # libproc (Darwin) or /proc (Linux) using only the Python stdlib.
        RSS_KB="$(python3 - "$SERVER_PID" <<'PYPROBE'
import ctypes
import os
import sys

pid = int(sys.argv[1])
if sys.platform == "darwin":
    lib = ctypes.CDLL(None)
    fn = lib.proc_pid_rusage
    fn.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    fn.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(256)
    rc = fn(pid, 2, buf)  # RUSAGE_INFO_V2
    if rc != 0:
        sys.exit("proc_pid_rusage failed with {}".format(rc))
    resident_bytes = int.from_bytes(buf.raw[64:72], "little")
    print(resident_bytes // 1024)
elif os.path.isfile("/proc/{}/status".format(pid)):
    with open("/proc/{}/status".format(pid), "r") as handle:
        for line in handle:
            if line.startswith("VmRSS:"):
                print(int(line.split()[1]))
                break
        else:
            sys.exit("VmRSS not found")
else:
    sys.exit("RSS probe not supported on this platform")
PYPROBE
)"
        ;;
esac
[[ -n "$RSS_KB" ]] || die "failed to measure server RSS"
RSS_MB="$(awk -v kb="$RSS_KB" 'BEGIN { printf "%.2f", kb / 1024 }')"

printf 'target=%s\nversion=%s\nbinary=%s\nbinary_bytes=%s\nbinary_mb=%s\nidle_rss_kb=%s\nidle_rss_mb=%s\n' \
    "$TARGET" "$VERSION" "$BIN_NAME" "$SIZE_BYTES" "$SIZE_MB" "$RSS_KB" "$RSS_MB" \
    > "$OUT_DIR/metrics-$TARGET.txt"
log "MEASURED binary=$SIZE_MB MB ($SIZE_BYTES bytes), idle RSS=$RSS_MB MB ($RSS_KB KB)"
cat "$OUT_DIR/metrics-$TARGET.txt"

log "self-check: stopping server gracefully"
kill -TERM "$SERVER_PID" 2>/dev/null || true
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        break
    fi
    sleep 0.3
done
if kill -0 "$SERVER_PID" 2>/dev/null; then
    kill -KILL "$SERVER_PID" 2>/dev/null || true
fi
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""

# Clean the staging/self-check tree explicitly (the EXIT trap also guarantees it).
rm -rf "$STAGE_ROOT"
STAGE_ROOT=""

log "OK: packaged $(basename "$SERVER_ARCHIVE") and $(basename "$SDK_ARCHIVE") in $OUT_DIR"
log "checksums: $OUT_DIR/SHA256SUMS.txt"
