#!/usr/bin/env python3
"""Static and smoke verification for Lizen deployment & release assets.

Python 3.9+, standard library only. Exits non-zero if any check fails.
Run from anywhere: ``python3 deploy/verify-deploy.py``.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]

PASSED: List[str] = []
FAILED: List[str] = []


def fail(message: str) -> None:
    FAILED.append(message)
    print("[FAIL] {}".format(message))


def ok(message: str) -> None:
    PASSED.append(message)
    print("[PASS] {}".format(message))


def read(rel: str) -> str:
    path = ROOT / rel
    if not path.is_file():
        fail("missing file: {}".format(rel))
        return ""
    return path.read_text(encoding="utf-8")


def check_contains(rel: str, text: str, needles: List[str], label: str) -> None:
    missing = [needle for needle in needles if needle not in text]
    if missing:
        for needle in missing:
            fail("{}: {} must contain {!r}".format(label, rel, needle))
    else:
        ok("{}: required markers present".format(label))


def check_regex(rel: str, text: str, pattern: str, label: str, expect: bool = True) -> None:
    matched = re.search(pattern, text, flags=re.MULTILINE) is not None
    if matched != expect:
        if expect:
            fail("{}: {} must match /{}/".format(label, rel, pattern))
        else:
            fail("{}: {} must NOT match /{}/".format(label, rel, pattern))
    else:
        ok("{}: pattern check passed".format(label))


def run_command(label: str, command: List[str]) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(
            command,
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=120,
        )
    except Exception as error:  # noqa: BLE001
        fail("{}: failed to run {}: {}".format(label, " ".join(command), error))
        return subprocess.CompletedProcess(command, 1, "", "")
    if proc.returncode != 0:
        fail(
            "{}: command exited {}: {}\n{}".format(
                label, proc.returncode, " ".join(command), proc.stdout
            )
        )
    else:
        ok("{}: exit 0".format(label))
    return proc


# ---------------------------------------------------------------------------
# 1. Dockerfile + .dockerignore
# ---------------------------------------------------------------------------
dockerfile = read("deploy/Dockerfile")
check_contains(
    "deploy/Dockerfile",
    dockerfile,
    [
        "FROM node:22-alpine AS web-builder",
        "FROM rust:1.90-bookworm AS rust-builder",
        "FROM gcr.io/distroless/cc-debian12:nonroot",
        "COPY web/package.json web/package-lock.json",
        "RUN npm ci",
        "COPY web/ ./",
        "RUN npm run build",
        "COPY --from=web-builder /src/web/dist ./web/dist",
        "cargo build --release --locked -p lizen-server --features embed-ui",
        "COPY --from=rust-builder /src/target/release/lizen /usr/local/bin/lizen",
        "--chown=65532:65532",
        "LIZEN_BIND=0.0.0.0:8080",
        "LIZEN_DATABASE_URL=sqlite:///data/lizen.db?mode=rwc",
        "LIZEN_MODE=self_hosted",
        "LIZEN_TRUST_PROXY=false",
        "LIZEN_COOKIE_SECURE=true",
        'VOLUME ["/data"]',
        "EXPOSE 8080",
        "USER nonroot:nonroot",
        "HEALTHCHECK",
        'CMD ["/usr/local/bin/lizen", "doctor"]',
        'ENTRYPOINT ["/usr/local/bin/lizen"]',
        'CMD ["serve"]',
    ],
    "Dockerfile",
)
stages = re.findall(r"^FROM\s+\S+\s+AS\s+(\S+)", dockerfile, flags=re.MULTILINE)
if stages[:3] == ["web-builder", "rust-builder", "runtime"]:
    ok("Dockerfile: three stages in order (web-builder, rust-builder, runtime)")
else:
    fail("Dockerfile: expected three ordered stages, found {}".format(stages))
if re.search(r"^\s*USER\s+(root|0)(\s|$)", dockerfile, flags=re.MULTILINE):
    fail("Dockerfile: final image must not run as root")
else:
    ok("Dockerfile: no root USER")
check_regex(
    "deploy/Dockerfile",
    dockerfile,
    r"LIZEN_MASTER_KEY\s*[=:]\s*[A-Za-z0-9_-]+:[A-Za-z0-9_-]{20,}",
    "Dockerfile no hardcoded master key",
    expect=False,
)

dockerignore = read(".dockerignore")
check_contains(
    ".dockerignore",
    dockerignore,
    [
        ".git",
        "target",
        "web/node_modules",
        "web/dist",
        "dist",
        "docs/tasks",
        "*.db",
        "*.sqlite*",
        "**/__pycache__",
        "sdks/csharp/**/bin",
        "sdks/csharp/**/obj",
    ],
    ".dockerignore",
)

# ---------------------------------------------------------------------------
# 2. Docker Compose base + overlays + .env.example
# ---------------------------------------------------------------------------
compose = read("deploy/docker-compose.yml")
check_contains(
    "deploy/docker-compose.yml",
    compose,
    [
        "build:",
        "context: ..",
        "dockerfile: deploy/Dockerfile",
        "LIZEN_MASTER_KEY: ${LIZEN_MASTER_KEY:?Run lizen keygen to set LIZEN_MASTER_KEY}",
        "LIZEN_TRUSTED_PROXIES",
        'read_only: true',
        'tmpfs: ["/tmp"]',
        'cap_drop: ["ALL"]',
        'security_opt: ["no-new-privileges:true"]',
        "restart: unless-stopped",
        'volumes: ["./data:/data"]',
        '"127.0.0.1:${LIZEN_PORT:-8080}:8080"',
        'user: "65532:65532"',
    ],
    "Compose base",
)
check_regex(
    "deploy/docker-compose.yml",
    compose,
    r"LIZEN_MASTER_KEY\s*:\s*(?!\$\{)[A-Za-z0-9_-]+:[A-Za-z0-9_-]{20,}",
    "Compose base no hardcoded master key",
    expect=False,
)

pg = read("deploy/docker-compose.postgres.yml")
check_contains(
    "deploy/docker-compose.postgres.yml",
    pg,
    [
        "postgres:16",
        "pg_isready",
        "condition: service_healthy",
        "LIZEN_DATABASE_URL: postgres://lizen:${POSTGRES_PASSWORD:?",
        "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?",
        "healthcheck:",
    ],
    "Compose PostgreSQL overlay",
)
check_regex(
    "deploy/docker-compose.postgres.yml",
    pg,
    r"^[ \t]*POSTGRES_PASSWORD[ \t]*:[ \t]*(?!\$\{)[^\s#]+",
    "PostgreSQL overlay has no default password",
    expect=False,
)

mysql = read("deploy/docker-compose.mysql.yml")
check_contains(
    "deploy/docker-compose.mysql.yml",
    mysql,
    [
        "mysql:8.4",
        "mysqladmin ping",
        "condition: service_healthy",
        "LIZEN_DATABASE_URL: mysql://lizen:${MYSQL_PASSWORD:?",
        "MYSQL_PASSWORD: ${MYSQL_PASSWORD:?",
        "MYSQL_RANDOM_ROOT_PASSWORD",
        "healthcheck:",
    ],
    "Compose MySQL overlay",
)
check_regex(
    "deploy/docker-compose.mysql.yml",
    mysql,
    r"^[ \t]*MYSQL_PASSWORD[ \t]*:[ \t]*(?!\$\{)[^\s#]+",
    "MySQL overlay has no default password",
    expect=False,
)

env_example = read("deploy/.env.example")
check_contains(
    "deploy/.env.example",
    env_example,
    [
        "LIZEN_MASTER_KEY=",
        "lizen keygen",
        "docker run --rm ghcr.io/tianf1/lizen:latest keygen",
        "LIZEN_PREVIOUS_MASTER_KEYS=",
        "LIZEN_DATABASE_URL",
        "LIZEN_BIND=",
        "LIZEN_MODE=",
        "LIZEN_TRUST_PROXY=",
        "LIZEN_TRUSTED_PROXIES=127.0.0.0/8,::1/128",
        "LIZEN_COOKIE_SECURE=",
        "LIZEN_CORS_ORIGINS=",
        "LIZEN_COOKIE_SECRET=",
        "LIZEN_UI_DIR=",
        "LIZEN_INIT_PASSWORD",
        "POSTGRES_PASSWORD=",
        "MYSQL_PASSWORD=",
        "never persist",
    ],
    ".env.example",
)
if re.search(r"^LIZEN_MASTER_KEY=[ \t]*\S+", env_example, flags=re.MULTILINE):
    fail(".env.example: LIZEN_MASTER_KEY must be blank by default")
else:
    ok(".env.example: LIZEN_MASTER_KEY left blank")
if re.search(r"^LIZEN_INIT_PASSWORD=[ \t]*\S+", env_example, flags=re.MULTILINE):
    fail(".env.example: LIZEN_INIT_PASSWORD must not carry a literal value")
else:
    ok(".env.example: no default administrator password")

# ---------------------------------------------------------------------------
# 3. GitHub Actions workflows
# ---------------------------------------------------------------------------
ci = read(".github/workflows/ci.yml")
check_contains(
    ".github/workflows/ci.yml",
    ci,
    [
        "permissions:",
        "contents: read",
        "concurrency:",
        "cancel-in-progress: true",
        "pull_request:",
        "rust-core:",
        "storage-db-matrix:",
        "web-and-embed-ui:",
        "sdks-matrix:",
        "deploy-check:",
        "cargo fmt --all -- --check",
        "cargo clippy --workspace --all-targets -- -D warnings",
        "cargo tree -p lizen-proto",
        "cargo tree -p lizen-sdk-core",
        "tokio",
        "openssl",
        "cargo test --workspace",
        "postgres:16",
        "mysql:8.4",
        "LIZEN_TEST_POSTGRES_URL",
        "LIZEN_TEST_MYSQL_URL",
        "test_external_database_backends_when_configured",
        "npm ci",
        "npm run build",
        "npm run lint",
        "cargo clippy -p lizen-server --all-targets --features embed-ui -- -D warnings",
        "cargo build -p lizen-server --features embed-ui",
        "ubuntu-latest",
        "macos-latest",
        "windows-latest",
        "dotnet-version: \"8.0.x\"",
        "python-version: \"3.11\"",
        "python3 sdks/verify_abi_parity.py",
        "python3 sdks/run_e2e.py",
        "python3 deploy/verify-deploy.py",
        "docker build -f deploy/Dockerfile -t lizen:ci-check .",
        "if (-not (Test-Path $py3))",
        "$py3 = Join-Path $pyDir \"python3.exe\"",
        'PYTHONUTF8: "1"',
        'PYTHONIOENCODING: "utf-8"',
    ],
    "CI workflow",
)
check_contains(
    ".github/workflows/ci.yml",
    ci,
    [
        "paths-ignore:",
        '- "docs/**"',
        '- "**/*.md"',
    ],
    "CI workflow docs paths-ignore",
)
if ci.count("paths-ignore:") >= 2:
    ok("CI workflow: paths-ignore present for both push and pull_request")
else:
    fail("CI workflow: paths-ignore must be configured for both push and pull_request")
if re.search(r"^\t", ci, flags=re.MULTILINE):
    fail("ci.yml contains tab characters (invalid YAML indentation)")
else:
    ok("ci.yml indentation uses spaces")

release = read(".github/workflows/release.yml")
check_contains(
    ".github/workflows/release.yml",
    release,
    [
        "workflow_dispatch:",
        "release_tag:",
        "contents: write",
        "packages: write",
        "x86_64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "i686-pc-windows-msvc",
        "lizen_sdk_core-i686-pc-windows-msvc.dll",
        "lizen-sdk-epl-i686-pc-windows-msvc.zip",
        "docker/build-push-action@v6",
        "platforms: linux/amd64",
        "ghcr.io",
        "docker/login-action@v3",
        "SHA256SUMS.txt",
        "softprops/action-gh-release@v2",
        "docker/setup-buildx-action@v3",
        "if (-not (Test-Path $py3))",
        "$py3 = Join-Path $pyDir \"python3.exe\"",
        'PYTHONUTF8: "1"',
        'PYTHONIOENCODING: "utf-8"',
    ],
    "Release workflow",
)
check_regex(
    ".github/workflows/release.yml",
    release,
    r"docker/setup-qemu-action",
    "Release workflow does not use QEMU emulation",
    expect=False,
)
check_regex(
    ".github/workflows/release.yml",
    release,
    r"platforms:\s*linux/amd64\s*,\s*linux/arm64",
    "Release workflow docker build is native linux/amd64 only",
    expect=False,
)
check_regex(
    ".github/workflows/release.yml",
    release,
    r"artifacts/\*\*/\*\.dll",
    "Release workflow never publishes bare DLL artifacts",
    expect=False,
)
check_contains(
    ".github/workflows/release.yml",
    release,
    [
        "required: true",
        "validate-tag:",
        "RELEASE_TAG: ${{ inputs.release_tag }}",
        r"^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$",
        'tag_no_v="${RELEASE_TAG#v}"',
        "ghcr.io/${{ github.repository_owner }}/lizen:${tag_no_v}",
    ],
    "Release workflow manual tag validation",
)
check_regex(
    ".github/workflows/release.yml",
    release,
    r"type=semver",
    "Release workflow docker tags never rely on ref-based type=semver",
    expect=False,
)
check_regex(
    ".github/workflows/release.yml",
    release,
    r"inputs\.release_tag\s*\|\|\s*github\.ref_name",
    "Release workflow never falls back to github.ref_name for release tags",
    expect=False,
)
check_regex(
    ".github/workflows/release.yml",
    release,
    r"^  push:\s*$",
    "Release workflow is manual workflow_dispatch only",
    expect=False,
)
check_regex(
    ".github/workflows/release.yml",
    release,
    r'tags:\s*\n\s*-\s*"v\*\.\*\.\*"',
    "Release workflow does not auto-trigger on version tags",
    expect=False,
)
if re.search(r"^\t", release, flags=re.MULTILINE):
    fail("release.yml contains tab characters (invalid YAML indentation)")
else:
    ok("release.yml indentation uses spaces")

# ---------------------------------------------------------------------------
# 4. systemd unit + Nginx template
# ---------------------------------------------------------------------------
service = read("deploy/lizen.service")
check_contains(
    "deploy/lizen.service",
    service,
    [
        "User=lizen",
        "Group=lizen",
        "EnvironmentFile=/etc/lizen/lizen.env",
        "WorkingDirectory=/var/lib/lizen",
        "ExecStart=/usr/local/bin/lizen serve",
        "Restart=on-failure",
        "RestartSec=3s",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "ProtectHome=true",
        "PrivateTmp=true",
        "ReadWritePaths=/var/lib/lizen",
    ],
    "systemd unit",
)

nginx = read("deploy/nginx-baota.conf")
check_contains(
    "deploy/nginx-baota.conf",
    nginx,
    [
        "location /v1/ws",
        "location /api/",
        "location /v1/rpc",
        "location /assets/",
        "location / {",
        "proxy_http_version 1.1;",
        "proxy_set_header Upgrade $http_upgrade;",
        'proxy_set_header Connection "upgrade";',
        "proxy_read_timeout 3600s;",
        "client_max_body_size 1m;",
        "proxy_set_header Host $host;",
        "proxy_set_header X-Real-IP $remote_addr;",
        "proxy_set_header X-Forwarded-For $remote_addr;",
        "proxy_set_header X-Forwarded-Proto $scheme;",
        'Cache-Control "no-store"',
        "max-age=2592000",
        "LIZEN_TRUST_PROXY=true",
        "LIZEN_TRUSTED_PROXIES=127.0.0.0/8,::1/128",
        "LIZEN_COOKIE_SECURE=true",
    ],
    "Nginx Baota template",
)
check_regex(
    "deploy/nginx-baota.conf",
    nginx,
    r"proxy_set_header\s+X-Forwarded-For\s+\$proxy_add_x_forwarded_for",
    "Nginx template must overwrite X-Forwarded-For (never append client-supplied hops)",
    expect=False,
)

# ---------------------------------------------------------------------------
# 5. Shell scripts: static checks, bash -n, installer dry-run
# ---------------------------------------------------------------------------
install = read("deploy/install.sh")
check_contains(
    "deploy/install.sh",
    install,
    [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "umask 077",
        "--binary",
        "--install-dir",
        "--data-dir",
        "--config-dir",
        "--email",
        "--dry-run",
        "LIZEN_INIT_PASSWORD",
        "read -r -s",
        "init --email",
        "nologin",
        "0750",
        "0600",
        "lizen doctor",
        "systemctl",
        "nginx-baota.conf",
        'chown -R lizen:lizen "$DATA_DIR"',
        'chmod 0750 "$DATA_DIR"',
        "UNIT_TARGET=\"/etc/systemd/system/lizen.service\"",
        "UNIT_TMP=\"${UNIT_TARGET}.tmp.$$\"",
        "ENV_PATH_REPLACEMENT=\"$(escape_sed \"$CONFIG_DIR/lizen.env\")\"",
        "DATA_DIR_REPLACEMENT=\"$(escape_sed \"$DATA_DIR\")\"",
        "INSTALL_BIN_REPLACEMENT=\"$(escape_sed \"$INSTALL_DIR/lizen\")\"",
        '-e "s|/etc/lizen/lizen.env|$ENV_PATH_REPLACEMENT|g"',
        '-e "s|/var/lib/lizen|$DATA_DIR_REPLACEMENT|g"',
        '-e "s|/usr/local/bin/lizen|$INSTALL_BIN_REPLACEMENT|g"',
        '"$SERVICE_SOURCE" > "$UNIT_TMP"',
        'mv -f "$UNIT_TMP" "$UNIT_TARGET"',
    ],
    "install.sh",
)
forbidden_flag = "--pass" + "word"
if forbidden_flag in install:
    fail("install.sh must never pass the administrator password as an argv flag")
else:
    ok("install.sh: password only via environment or hidden prompt")
if re.search(r"init[^\n]*" + re.escape(forbidden_flag), install):
    fail("install.sh: init command must not receive a password flag")
else:
    ok("install.sh: init invocation has no password flag")
if "DRY_RUN" in install and "exit 0" in install:
    ok("install.sh: dry-run exits before host mutation")
else:
    fail("install.sh: dry-run guard missing")
ownership_markers = [
    '"$BIN" init --email "$ADMIN_EMAIL"',
    'log "running lizen doctor"',
    'chown -R lizen:lizen "$DATA_DIR"',
    'chmod 0750 "$DATA_DIR"',
    'mv -f "$UNIT_TMP" "$UNIT_TARGET"',
    "systemctl daemon-reload",
]
ownership_positions = [install.find(marker) for marker in ownership_markers]
if any(position < 0 for position in ownership_positions):
    fail("install.sh: could not locate all init/doctor -> chown -> chmod -> unit -> start markers")
elif ownership_positions != sorted(ownership_positions):
    fail(
        "install.sh: data ownership handoff must run after init/doctor and before unit install/service start"
    )
else:
    ok(
        "install.sh: chown -R lizen:lizen + chmod 0750 run after init/doctor and before service start"
    )
direct_unit_copy = (
    'install -m 0644 -o root -g root "$SERVICE_SOURCE" /etc/systemd/system/lizen.service'
)
if direct_unit_copy in install:
    fail("install.sh: must render the unit template instead of copying hard-coded paths")
else:
    ok("install.sh: systemd unit paths are rendered from --install-dir/--data-dir/--config-dir")
if "escape_sed()" in install and install.find("escape_sed()") < install.find(
    '-e "s|/etc/lizen/lizen.env|$ENV_PATH_REPLACEMENT|g"'
):
    ok("install.sh: unit template renderer escapes sed replacement metacharacters")
else:
    fail("install.sh: unit template renderer missing sed escaping helper")

packager = read("deploy/package-release.sh")
check_contains(
    "deploy/package-release.sh",
    packager,
    [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "--out-dir",
        "--target",
        "--skip-web-install",
        "npm run build",
        "web/dist/index.html",
        "--release --locked -p lizen-server --features embed-ui",
        "--release --locked -p lizen-sdk-core",
        "liblizen_sdk_core.a",
        "lizen_core.h",
        "SHA256SUMS.txt",
        "shasum -a 256",
        "sha256sum",
        "[OK] frontend: embedded",
        "serve --cookie-secure=false",
        "/healthz",
        "getsockname",
        "proc_pid_rusage",
        "VmRSS",
        '<div id="root">',
        "mktemp -d",
        "exit 0",
        "msys*|cygwin*",
        'SELFCHECK_DB_DIR="$(cygpath -m "$SELFCHECK_DIR")"',
        'DB_URL="sqlite://$SELFCHECK_DB_DIR/lizen.db?mode=rwc"',
    ],
    "package-release.sh",
)
if re.search(r"rm -rf [\"']?/", packager):
    fail("package-release.sh must not rm -rf an absolute directory literal")
else:
    ok("package-release.sh: never deletes a hard-coded absolute path")
if re.search(r"init[^\n]*" + re.escape(forbidden_flag), packager):
    fail("package-release.sh: init must not receive a password flag")
else:
    ok("package-release.sh: init uses LIZEN_INIT_PASSWORD env only")

run_command("bash -n deploy/install.sh", ["bash", "-n", "deploy/install.sh"])
run_command("bash -n deploy/package-release.sh", ["bash", "-n", "deploy/package-release.sh"])

dry_run = run_command(
    "install.sh --dry-run",
    [
        "bash",
        "deploy/install.sh",
        "--dry-run",
        "--binary",
        "target/debug/lizen",
        "--email",
        "admin@example.com",
    ],
)
if dry_run.returncode == 0:
    markers = [
        "DRY RUN",
        "admin@example.com",
        "LIZEN_INIT_PASSWORD",
        "0750",
        "0600",
        "plan.permissions_handoff=chown -R lizen:lizen",
        "plan.unit_rendering=EnvironmentFile=",
    ]
    missing = [marker for marker in markers if marker not in dry_run.stdout]
    if missing:
        fail("install.sh --dry-run output missing: {}".format(", ".join(missing)))
    else:
        ok("install.sh --dry-run output contains the planned safe steps")

deploy_readme = read("deploy/README.md")
check_contains(
    "deploy/README.md",
    deploy_readme,
    [
        "sudo --preserve-env=LIZEN_INIT_PASSWORD bash deploy/install.sh --binary ./lizen --email admin@example.com",
        "LIZEN_TRUSTED_PROXIES",
    ],
    "deploy README non-interactive install",
)
if "sudo -E env LIZEN_INIT_PASSWORD" in deploy_readme:
    fail("deploy/README.md: do not expose LIZEN_INIT_PASSWORD via env process argv")
else:
    ok("deploy/README.md: preserves password only through sudo --preserve-env")

# ---------------------------------------------------------------------------
# 6. Secret / weak-default scan across deployment surfaces
# ---------------------------------------------------------------------------
SCAN_FILES = [
    "deploy/Dockerfile",
    "deploy/docker-compose.yml",
    "deploy/docker-compose.postgres.yml",
    "deploy/docker-compose.mysql.yml",
    "deploy/.env.example",
    "deploy/install.sh",
    "deploy/package-release.sh",
    "deploy/lizen.service",
    "deploy/nginx-baota.conf",
    "deploy/README.md",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
]
hardcoded_key = re.compile(r"LIZEN_MASTER_KEY\s*[=:]\s*['\"]?(?!\$\{?)[A-Za-z0-9_-]+:[A-Za-z0-9_-]{20,}")
hardcoded_password = re.compile(r"LIZEN_INIT_PASSWORD[ \t]*=[ \t]*[^\s\$\"'<]{8,}")
weak_words = ["changeme", "admin123", "password123", "AdminPass", "lizen123", "defaultpassword"]
secret_problems: List[str] = []
for rel in SCAN_FILES:
    content = read(rel)
    if hardcoded_key.search(content):
        secret_problems.append("{}: hardcoded LIZEN_MASTER_KEY-like value".format(rel))
    if rel not in ("deploy/install.sh", "deploy/package-release.sh"):
        if hardcoded_password.search(content):
            secret_problems.append("{}: hardcoded LIZEN_INIT_PASSWORD-like value".format(rel))
    lowered = content.lower()
    for word in weak_words:
        if word.lower() in lowered:
            secret_problems.append("{}: weak default token {!r}".format(rel, word))
if secret_problems:
    for problem in secret_problems:
        fail("secret scan: {}".format(problem))
else:
    ok("secret scan: no hardcoded master key, admin password or weak defaults")

# ---------------------------------------------------------------------------
# 7. Bilingual README honesty checks
# ---------------------------------------------------------------------------
readme_en = read("README.md")
check_contains(
    "README.md",
    readme_en,
    [
        "v0.1",
        "v0.2",
        "v1.0",
        "Roadmap",
        "QuickJS",
        "Redis",
        "multi-tenant",
        "verify-deploy.py",
        "package-release.sh",
        "sdks/cpp/README.md",
        "sdks/csharp/README.md",
        "sdks/python/README.md",
        "sdks/epl/README.md",
        "docs/client-hardening.md",
    ],
    "English README",
)
readme_zh = read("README.zh-CN.md")
check_contains(
    "README.zh-CN.md",
    readme_zh,
    [
        "v0.1",
        "v0.2",
        "v1.0",
        "规划",
        "QuickJS",
        "Redis",
        "多租户",
        "verify-deploy.py",
        "package-release.sh",
        "sdks/cpp/README.md",
        "sdks/csharp/README.md",
        "sdks/python/README.md",
        "sdks/epl/README.md",
        "docs/client-hardening.md",
    ],
    "Chinese README",
)
check_contains(
    "README.md",
    readme_en,
    [
        "| EPL (易语言) | Windows 32-bit x86 DLL (i686-pc-windows-msvc), cdecl | [sdks/epl/README.md](./sdks/epl/README.md) |",
    ],
    "English README EPL platform row",
)
check_contains(
    "README.zh-CN.md",
    readme_zh,
    [
        "| 易语言（EPL） | Windows 32 位 x86 DLL（i686-pc-windows-msvc），cdecl | [sdks/epl/README.md](./sdks/epl/README.md) |",
    ],
    "Chinese README EPL platform row",
)
for rel, text in (("README.md", readme_en), ("README.zh-CN.md", readme_zh)):
    if hardcoded_key.search(text) or hardcoded_password.search(text):
        fail("{}: contains a hardcoded key or password".format(rel))
    else:
        ok("{}: no hardcoded key or password".format(rel))

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
print("")
print("verify-deploy: {} passed, {} failed".format(len(PASSED), len(FAILED)))
if FAILED:
    print("FAILED CHECKS:")
    for item in FAILED:
        print("  - {}".format(item))
    sys.exit(1)
print("ALL DEPLOYMENT CHECKS PASSED")
