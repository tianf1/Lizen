#!/usr/bin/env bash
# Lizen bare-metal Linux installer (systemd + optional Baota/Nginx reverse proxy).
#
# The initial administrator password is taken ONLY from the LIZEN_INIT_PASSWORD
# environment variable or a hidden terminal prompt. It is never placed on any
# command line, never written to disk and never printed.
#
# Use --dry-run to validate parameters and print the plan without touching the
# host (safe to run as a non-root user).
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: deploy/install.sh [options]

Options:
  --binary <path>       Local lizen release binary to install
  --install-dir <dir>   Binary install directory (default: /usr/local/bin)
  --data-dir <dir>      Persistent data directory (default: /var/lib/lizen)
  --config-dir <dir>    Configuration directory (default: /etc/lizen)
  --email <address>     Initial administrator email (required)
  --dry-run             Print the plan and validate inputs without modifying the host
  -h, --help            Show this help

Environment:
  LIZEN_INIT_PASSWORD   Initial administrator password for the one-time `lizen init`.
                        If unset during a real install, a hidden prompt is used.
USAGE
}

log() { printf '[lizen-install] %s\n' "$*"; }
die() { printf '[lizen-install] ERROR: %s\n' "$*" >&2; exit 1; }

BINARY=""
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/var/lib/lizen"
CONFIG_DIR="/etc/lizen"
ADMIN_EMAIL=""
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary)
            [[ $# -ge 2 ]] || die "--binary requires a path"
            BINARY="$2"
            shift 2
            ;;
        --install-dir)
            [[ $# -ge 2 ]] || die "--install-dir requires a path"
            INSTALL_DIR="$2"
            shift 2
            ;;
        --data-dir)
            [[ $# -ge 2 ]] || die "--data-dir requires a path"
            DATA_DIR="$2"
            shift 2
            ;;
        --config-dir)
            [[ $# -ge 2 ]] || die "--config-dir requires a path"
            CONFIG_DIR="$2"
            shift 2
            ;;
        --email)
            [[ $# -ge 2 ]] || die "--email requires an address"
            ADMIN_EMAIL="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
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

[[ -n "$ADMIN_EMAIL" ]] || die "--email is required"
[[ "$ADMIN_EMAIL" != *[[:space:]]* ]] || die "--email must not contain whitespace"
case "$ADMIN_EMAIL" in
    *@*.*) ;;
    *) die "--email is malformed: $ADMIN_EMAIL" ;;
esac
case "$ADMIN_EMAIL" in
    *@*@*) die "--email is malformed: $ADMIN_EMAIL" ;;
esac

for path_var in INSTALL_DIR DATA_DIR CONFIG_DIR; do
    eval "path_value=\${$path_var}"
    case "$path_value" in
        /*) ;;
        *) die "$path_var must be an absolute path: $path_value" ;;
    esac
    case "$path_value" in
        *..*|*' '*) die "$path_var contains an unsupported path component: $path_value" ;;
    esac
done

if [[ -n "$BINARY" ]]; then
    case "$BINARY" in
        /*) ;;
        *) BINARY="$(pwd)/$BINARY" ;;
    esac
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_SOURCE="$SCRIPT_DIR/lizen.service"
NGINX_SOURCE="$SCRIPT_DIR/nginx-baota.conf"
ENV_TEMPLATE="$SCRIPT_DIR/.env.example"

# ---------------------------------------------------------------------------
# Dry run: validate and print the plan only. No host mutation below this point
# is executed in dry-run mode.
# ---------------------------------------------------------------------------
if [[ "$DRY_RUN" -eq 1 ]]; then
    log "DRY RUN: no host files, users or services will be changed"
    log "plan.binary_source=${BINARY:-<not provided>}"
    if [[ -n "$BINARY" && -x "$BINARY" ]]; then
        log "plan.binary_check=executable ($BINARY)"
    elif [[ -n "$BINARY" ]]; then
        log "plan.binary_check=not present locally (a real install requires an executable at this path)"
    else
        log "plan.binary_check=missing --binary"
    fi
    log "plan.install_dir=$INSTALL_DIR (binary -> $INSTALL_DIR/lizen, mode 0755)"
    log "plan.data_dir=$DATA_DIR (owner lizen:lizen, mode 0750)"
    log "plan.config_dir=$CONFIG_DIR (owner root:lizen, mode 0750)"
    log "plan.env_file=$CONFIG_DIR/lizen.env (mode 0600, umask 077)"
    log "plan.system_user=lizen (system account, nologin shell)"
    log "plan.service_unit=/etc/systemd/system/lizen.service (from $SERVICE_SOURCE)"
    log "plan.master_key=generated with 'lizen keygen' on first install into lizen.env"
    log "plan.init_password=read from LIZEN_INIT_PASSWORD environment variable or hidden prompt; never argv"
    log "plan.admin_email=$ADMIN_EMAIL"
    log "plan.permissions_handoff=chown -R lizen:lizen $DATA_DIR; chmod 0750 $DATA_DIR (after init/doctor, before service start)"
    log "plan.unit_rendering=EnvironmentFile=$CONFIG_DIR/lizen.env WorkingDirectory=$DATA_DIR ExecStart=$INSTALL_DIR/lizen serve"
    log "plan.steps=create user -> install binary -> write env -> lizen init (first run) -> lizen doctor -> hand data ownership to lizen -> render/install unit -> enable lizen.service"
    log "plan.reverse_proxy=Baota/Nginx HTTPS template: $NGINX_SOURCE (set LIZEN_TRUST_PROXY=true and LIZEN_COOKIE_SECURE=true)"
    exit 0
fi

# ---------------------------------------------------------------------------
# Real installation
# ---------------------------------------------------------------------------
[[ "$(id -u)" -eq 0 ]] || die "real installation requires root; use --dry-run to preview"
[[ -n "$BINARY" ]] || die "--binary is required for a real installation"
[[ -f "$BINARY" && -x "$BINARY" ]] || die "--binary is not an executable file: $BINARY"
[[ -f "$SERVICE_SOURCE" ]] || die "missing systemd unit template: $SERVICE_SOURCE"
[[ -f "$NGINX_SOURCE" ]] || die "missing nginx template: $NGINX_SOURCE"
command -v systemctl >/dev/null 2>&1 || die "systemctl is required"

# Lock down every file created below.
umask 077

log "creating system user 'lizen' (no login shell)"
if ! id -u lizen >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir "$DATA_DIR" --shell /usr/sbin/nologin lizen
    elif command -v adduser >/dev/null 2>&1; then
        adduser --system --no-create-home --home "$DATA_DIR" --shell /usr/sbin/nologin lizen
    else
        die "neither useradd nor adduser is available"
    fi
fi

log "creating directories with least privilege"
install -d -m 0755 "$INSTALL_DIR"
install -d -m 0750 -o root -g lizen "$CONFIG_DIR"
install -d -m 0750 -o lizen -g lizen "$DATA_DIR"

log "installing binary to $INSTALL_DIR/lizen"
install -m 0755 -o root -g root "$BINARY" "$INSTALL_DIR/lizen"
BIN="$INSTALL_DIR/lizen"

ENV_FILE="$CONFIG_DIR/lizen.env"
if [[ ! -f "$ENV_FILE" ]]; then
    log "generating master key and writing $ENV_FILE (mode 0600)"
    MASTER_KEY="$("$BIN" keygen)"
    case "$MASTER_KEY" in
        *:*:*) die "unexpected keygen output format" ;;
        *:*) ;;
        *) die "keygen did not return a valid master key" ;;
    esac
    DB_URL="sqlite://$DATA_DIR/lizen.db?mode=rwc"
    {
        printf '# Generated by deploy/install.sh on install. Keep this file secret.\n'
        printf 'LIZEN_MASTER_KEY=%s\n' "$MASTER_KEY"
        printf 'LIZEN_DATABASE_URL=%s\n' "$DB_URL"
        printf 'LIZEN_BIND=127.0.0.1:8080\n'
        printf 'LIZEN_MODE=self_hosted\n'
        printf 'LIZEN_TRUST_PROXY=false\n'
        printf 'LIZEN_COOKIE_SECURE=true\n'
    } > "$ENV_FILE"
    unset MASTER_KEY
fi
chmod 0600 "$ENV_FILE"
chown root:root "$ENV_FILE"

# Read simple KEY=VALUE entries without executing the file as shell code.
env_get() {
    sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1
}
MASTER_KEY_VALUE="$(env_get LIZEN_MASTER_KEY)"
DATABASE_URL_VALUE="$(env_get LIZEN_DATABASE_URL)"
[[ -n "$MASTER_KEY_VALUE" ]] || die "LIZEN_MASTER_KEY is missing from $ENV_FILE"
[[ -n "$DATABASE_URL_VALUE" ]] || die "LIZEN_DATABASE_URL is missing from $ENV_FILE"

# Avoid inheriting unrelated runtime overrides from the caller's shell.
unset LIZEN_UI_DIR || true
unset LIZEN_PREVIOUS_MASTER_KEYS || true
unset LIZEN_COOKIE_SECRET || true
unset LIZEN_CORS_ORIGINS || true

# `lizen doctor` prints one [OK]/[FAIL] line per check. A missing
# admin_initialized check means this is a fresh database and needs `init`.
log "checking whether the database is already initialized"
DOCTOR_PROBE="$({
    LIZEN_MASTER_KEY="$MASTER_KEY_VALUE" \
    LIZEN_DATABASE_URL="$DATABASE_URL_VALUE" \
    "$BIN" doctor
} 2>&1 || true)"
if printf '%s\n' "$DOCTOR_PROBE" | grep -q '^\[OK\] admin_initialized:'; then
    log "existing administrator found; skipping init"
else
    PASSWORD="${LIZEN_INIT_PASSWORD:-}"
    if [[ -z "$PASSWORD" ]]; then
        if [[ -t 0 ]]; then
            printf 'Initial administrator password (8-256 chars, hidden): '
            read -r -s PASSWORD
            printf '\n'
            printf 'Confirm password: '
            read -r -s PASSWORD_CONFIRM
            printf '\n'
            [[ "$PASSWORD" == "$PASSWORD_CONFIRM" ]] || die "passwords do not match"
            unset PASSWORD_CONFIRM
        else
            die "LIZEN_INIT_PASSWORD is required when stdin is not a terminal"
        fi
    fi
    [[ ${#PASSWORD} -ge 8 ]] || die "administrator password must be at least 8 characters"
    log "initializing database and bootstrap administrator $ADMIN_EMAIL"
    if ! LIZEN_MASTER_KEY="$MASTER_KEY_VALUE" \
         LIZEN_DATABASE_URL="$DATABASE_URL_VALUE" \
         LIZEN_INIT_PASSWORD="$PASSWORD" \
         "$BIN" init --email "$ADMIN_EMAIL"; then
        unset PASSWORD
        die "lizen init failed"
    fi
    unset PASSWORD
fi

log "running lizen doctor"
if ! LIZEN_MASTER_KEY="$MASTER_KEY_VALUE" \
     LIZEN_DATABASE_URL="$DATABASE_URL_VALUE" \
     "$BIN" doctor; then
    die "lizen doctor reported failures; fix them before starting the service"
fi
unset MASTER_KEY_VALUE DATABASE_URL_VALUE DOCTOR_PROBE

# `init` and `doctor` run as root under `umask 077`, so SQLite files such as
# lizen.db / -wal / -shm may have been created as root:root 0600. Hand the
# whole data directory back to the unprivileged service account before the
# unit is ever started, otherwise `User=lizen` fails with "Permission denied".
log "handing data directory ownership to lizen:lizen (mode 0750)"
chown -R lizen:lizen "$DATA_DIR"
chmod 0750 "$DATA_DIR"

# Render the unit template so custom --install-dir / --data-dir / --config-dir
# values are honored by EnvironmentFile, WorkingDirectory, ReadWritePaths and
# ExecStart. Escape sed replacement metacharacters in the configured paths.
escape_sed() {
    printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'
}
UNIT_TARGET="/etc/systemd/system/lizen.service"
UNIT_TMP="${UNIT_TARGET}.tmp.$$"
ENV_PATH_REPLACEMENT="$(escape_sed "$CONFIG_DIR/lizen.env")"
DATA_DIR_REPLACEMENT="$(escape_sed "$DATA_DIR")"
INSTALL_BIN_REPLACEMENT="$(escape_sed "$INSTALL_DIR/lizen")"
log "rendering systemd unit for EnvironmentFile=$CONFIG_DIR/lizen.env WorkingDirectory=$DATA_DIR ExecStart=$INSTALL_DIR/lizen serve"
sed \
    -e "s|/etc/lizen/lizen.env|$ENV_PATH_REPLACEMENT|g" \
    -e "s|/var/lib/lizen|$DATA_DIR_REPLACEMENT|g" \
    -e "s|/usr/local/bin/lizen|$INSTALL_BIN_REPLACEMENT|g" \
    "$SERVICE_SOURCE" > "$UNIT_TMP"
chmod 0644 "$UNIT_TMP"
chown root:root "$UNIT_TMP"
mv -f "$UNIT_TMP" "$UNIT_TARGET"
log "installed rendered systemd unit $UNIT_TARGET"

if [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload
    systemctl enable lizen.service
    systemctl restart lizen.service
    log "lizen.service enabled and started"
else
    log "systemd is not active on this host; unit installed but not started"
fi

log "install complete"
log "Baota / Nginx reverse proxy template: $NGINX_SOURCE"
log "In Baota: create the HTTPS site, replace YOUR_DOMAIN and certificate paths, paste the template."
log "Behind Nginx HTTPS, set LIZEN_TRUST_PROXY=true and LIZEN_COOKIE_SECURE=true in $ENV_FILE,"
log "then run: systemctl restart lizen"
log "Admin login: https://YOUR_DOMAIN/  (email: $ADMIN_EMAIL, mandatory TOTP enrollment on first login)"
