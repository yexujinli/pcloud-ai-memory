#!/bin/sh
# CLOUD-01 B1-R2 strict first-install deployer (production branch).
# Real src/migrations directories inside the install root (no symlinks), data
# prepared before switching to the service identity, root-only secrets supplied
# to the service via systemd and to diagnostics via the environment.
# System commands are overridable for isolated verification only.
set -u

INSTALL_ROOT="${PCLOUD_INSTALL_ROOT:-/srv/pcloud}"
ETC_ROOT="${PCLOUD_ETC_ROOT:-/etc/pcloud}"
SERVICE_USER="${PCLOUD_SERVICE_USER:-pcloud}"
VERSION=""; PACKAGE=""; EXPECT_SHA=""; PASSWORD_FILE=""
ACCESS_MODE="${PCLOUD_ACCESS_MODE:-public}"
NO_VENV=0; ENABLE_AUTOSTART=0; SKIP_START=0; DRY_RUN=0
PYTHON="${PCLOUD_PYTHON:-python3}"
ID_CMD="${PCLOUD_ID:-id}"; USERADD_CMD="${PCLOUD_USERADD:-useradd}"
CHOWN_CMD="${PCLOUD_CHOWN:-chown}"; SYSTEMCTL_CMD="${PCLOUD_SYSTEMCTL:-systemctl}"
RUNUSER_CMD="${PCLOUD_RUNUSER:-runuser}"; CURL_CMD="${PCLOUD_CURL:-curl}"
SECRETS="$ETC_ROOT/pcloud-secrets.env"
ENVFILE="$ETC_ROOT/pcloud.env"
DATA="$INSTALL_ROOT/data"
RELEASES="$INSTALL_ROOT/releases"
HISTORY="$INSTALL_ROOT/.deploy-history"
UNIT_DIR="${PCLOUD_UNIT_DIR:-/etc/systemd/system}"
SECRET_MODE_STRICT="${PCLOUD_SECRET_MODE_STRICT:-1}"
STARTED=0

usage() { echo "usage: deploy.sh --package FILE --version VER [--sha256 HEX] [--password-file FILE]" >&2
          echo "  [--install-root DIR] [--etc-root DIR] [--python PATH] [--no-venv]" >&2
          echo "  [--access-mode public|ssh_tunnel] [--enable-autostart] [--skip-start] [--dry-run]" >&2; exit 2; }
while [ $# -gt 0 ]; do
    case "$1" in
        --package) PACKAGE="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --sha256) EXPECT_SHA="$2"; shift 2 ;;
        --password-file) PASSWORD_FILE="$2"; shift 2 ;;
        --install-root) INSTALL_ROOT="$2"; DATA="$INSTALL_ROOT/data"; RELEASES="$INSTALL_ROOT/releases"; HISTORY="$INSTALL_ROOT/.deploy-history"; shift 2 ;;
        --etc-root) ETC_ROOT="$2"; SECRETS="$ETC_ROOT/pcloud-secrets.env"; ENVFILE="$ETC_ROOT/pcloud.env"; shift 2 ;;
        --python) PYTHON="$2"; shift 2 ;;
        --access-mode) ACCESS_MODE="$2"; shift 2 ;;
        --no-venv) NO_VENV=1; shift ;;
        --enable-autostart) ENABLE_AUTOSTART=1; shift ;;
        --skip-start) SKIP_START=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done
[ -n "$PACKAGE" ] && [ -n "$VERSION" ] || usage
case "$ACCESS_MODE" in
    public) FILES_HOST="${PCLOUD_FILES_HOST:-files.example.com}"; PUBLIC_ORIGIN="https://${FILES_HOST}" ;;
    ssh_tunnel) FILES_HOST="localhost"; PUBLIC_ORIGIN="http://localhost:18080" ;;
    *) echo "DEPLOY_FAILED: unsupported --access-mode: $ACCESS_MODE" >&2; exit 2 ;;
esac
[ -f "$PACKAGE" ] || { echo "DEPLOY_FAILED: package not found: $PACKAGE" >&2; exit 2; }

native() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
if command -v cygpath >/dev/null 2>&1; then PYTHON="$(cygpath -w "$PYTHON")"; PACKAGE="$(cygpath -w "$PACKAGE")"; fi

stop_new_service() {
    if [ "$STARTED" -eq 1 ]; then
        if "$SYSTEMCTL_CMD" stop pcloud.service; then
            echo "WITHDRAWN: stopped newly started pcloud.service"
        else
            echo "WITHDRAW_FAILED: could not stop pcloud.service; manual check required" >&2
        fi
        STARTED=0
    fi
}
fail() { code="$2"; echo "DEPLOY_FAILED: $1" >&2; stop_new_service; exit "$code"; }

# ---- strict first install: refuse existing deployment artifacts (allow pre-installed runtime/venv)
for existing_path in "$INSTALL_ROOT/src" "$INSTALL_ROOT/migrations" "$INSTALL_ROOT/releases" "$DATA" "$HISTORY"; do
    if [ -e "$existing_path" ] && [ -n "$(ls -A "$existing_path" 2>/dev/null || printf 1)" ]; then
        fail "existing deployment resource is present: $existing_path" 3
    fi
done
if [ -e "$ENVFILE" ]; then fail "existing environment file under $ETC_ROOT" 3; fi
if [ -e "$DATA/files/files.db" ] || [ -e "$DATA/ai/memory.db" ]; then fail "existing database under $DATA" 3; fi
if [ -d "$DATA/keys" ] && [ -n "$(ls -A "$DATA/keys" 2>/dev/null)" ]; then fail "existing key material" 3; fi
if [ -e "$UNIT_DIR/pcloud.service" ]; then fail "existing service unit" 3; fi

"$PYTHON" -c 'import sqlite3,sys;v=tuple(int(x) for x in sqlite3.sqlite_version.split(".")[:3]);sys.exit(0 if v>=(3,51,3) else 1)' \
    || fail "selected interpreter does not meet Python/SQLite >= 3.51.3 requirement" 2

if [ -n "$EXPECT_SHA" ]; then
    actual=$("$PYTHON" -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$PACKAGE") || fail "cannot hash package" 2
    [ "$actual" = "$EXPECT_SHA" ] || fail "package sha256 mismatch" 2
fi

if [ "$DRY_RUN" -eq 1 ]; then echo "DEPLOY_DRY_RUN_OK: root=$INSTALL_ROOT version=$VERSION"; exit 0; fi

mkdir -p "$INSTALL_ROOT" "$RELEASES" "$HISTORY" "$ETC_ROOT" || fail "cannot create directories" 5
chmod 0755 "$INSTALL_ROOT" 2>/dev/null || true
chmod 0700 "$HISTORY" 2>/dev/null || true

STAGE="$INSTALL_ROOT/.stage-$$"
mkdir -p "$STAGE" || fail "cannot create staging" 5
trap 'rm -rf "$STAGE"' EXIT
PKG="$(native "$PACKAGE")" DEST="$(native "$STAGE")" "$PYTHON" - <<'PY' || fail "cannot extract package" 2
import os, tarfile
with tarfile.open(os.environ["PKG"], "r:gz") as archive:
    try:
        archive.extractall(os.environ["DEST"], filter="data")
    except TypeError:
        archive.extractall(os.environ["DEST"])
PY
SRC="$STAGE/pcloud-$VERSION"
[ -d "$SRC" ] || fail "package layout unexpected" 2
MANIFEST_DIR="$(native "$SRC")" "$PYTHON" - <<'PY' || fail "manifest verification failed" 2
import hashlib, json, os, pathlib, sys
root = pathlib.Path(os.environ["MANIFEST_DIR"])
bad = 0
for item in json.loads((root / "MANIFEST.json").read_text("utf-8"))["files"]:
    path = root / item["path"]
    if not path.is_file():
        print("missing", item["path"], file=sys.stderr); bad += 1; continue
    data = path.read_bytes()
    if len(data) != item["size"] or hashlib.sha256(data).hexdigest() != item["sha256"]:
        print("mismatch", item["path"], file=sys.stderr); bad += 1
sys.exit(1 if bad else 0)
PY

mv "$SRC" "$RELEASES/$VERSION" || fail "cannot store release" 5
rm -rf "$STAGE"; trap - EXIT
cp -a "$RELEASES/$VERSION/src" "$INSTALL_ROOT/src" || fail "cannot install src" 5
cp -a "$RELEASES/$VERSION/migrations" "$INSTALL_ROOT/migrations" || fail "cannot install migrations" 5
chmod -R a+rX "$RELEASES/$VERSION" "$INSTALL_ROOT/src" "$INSTALL_ROOT/migrations" 2>/dev/null || true
[ -f "$INSTALL_ROOT/src/pcloud/__init__.py" ] || fail "installed src incomplete" 5
[ -d "$INSTALL_ROOT/migrations/files" ] && [ -d "$INSTALL_ROOT/migrations/memory" ] || fail "installed migrations incomplete" 5

# Create service user BEFORE creating/chowning data (fix B1-R2 ordering bug)
if ! "$ID_CMD" "$SERVICE_USER" >/dev/null 2>&1; then
    "$USERADD_CMD" --system --home "$INSTALL_ROOT" --shell /usr/sbin/nologin "$SERVICE_USER" || fail "cannot create service user" 5
fi

# data is created and owned before the service identity is used (R1-F03)
mkdir -p "$DATA/keys" || fail "cannot create data root" 5
"$CHOWN_CMD" -R "$SERVICE_USER:$SERVICE_USER" "$DATA" || fail "cannot set data ownership" 5
chmod 0700 "$DATA" "$DATA/keys" || fail "cannot set data permissions" 5

printf 'RELEASE=%s\nPREVIOUS=\n' "$RELEASES/$VERSION" > "$HISTORY/first-install.env" || fail "cannot write history" 5
chmod 0600 "$HISTORY/first-install.env" 2>/dev/null || true
chmod 0700 "$HISTORY" 2>/dev/null || true

cat > "$ENVFILE" <<EOF
PCLOUD_ENV=production
PCLOUD_ACCESS_MODE=$ACCESS_MODE
PCLOUD_DATA_ROOT=$DATA
PCLOUD_BIND_HOST=127.0.0.1
PCLOUD_BIND_PORT=18080
PCLOUD_FILES_HOST=$FILES_HOST
PCLOUD_PUBLIC_ORIGIN=$PUBLIC_ORIGIN
PCLOUD_API_HOST=${PCLOUD_API_HOST:-api.example.com}
PCLOUD_PROJECT_API=0
EOF
chmod 0600 "$ENVFILE" || fail "cannot secure env file" 5

TURNSTILE_SECRET=""
TURNSTILE_SITEKEY=""
if [ "$ACCESS_MODE" = "public" ]; then
    [ -f "$SECRETS" ] || fail "missing secret supply: $SECRETS" 4
    if [ "$SECRET_MODE_STRICT" -eq 1 ]; then
        "$PYTHON" -c 'import os,stat,sys;sys.exit(0 if stat.S_IMODE(os.stat(sys.argv[1]).st_mode)==0o600 else 1)' "$(native "$SECRETS")" \
            || fail "secret file must be mode 0600" 4
    fi
    for key in PCLOUD_SECRET_TURNSTILE_SECRET PCLOUD_TURNSTILE_SITE_KEY; do
        grep -Eq "^[[:space:]]*$key=.+" "$SECRETS" || fail "secret file missing $key" 4
    done
    TURNSTILE_SECRET=$(grep -E '^[[:space:]]*PCLOUD_SECRET_TURNSTILE_SECRET=' "$SECRETS" | head -n 1 | cut -d= -f2-)
    TURNSTILE_SITEKEY=$(grep -E '^[[:space:]]*PCLOUD_TURNSTILE_SITE_KEY=' "$SECRETS" | head -n 1 | cut -d= -f2-)
fi

if [ "$NO_VENV" -eq 1 ]; then
    RUNPY="$PYTHON"
else
    "$PYTHON" -m venv "$INSTALL_ROOT/venv" || fail "cannot create venv" 5
    "$INSTALL_ROOT/venv/bin/pip" install --no-cache-dir -r "$RELEASES/$VERSION/requirements.lock" || fail "dependency install failed" 5
    RUNPY="$INSTALL_ROOT/venv/bin/python"
fi

run_pcloud() {
    "$RUNUSER_CMD" -u "$SERVICE_USER" -- env PCLOUD_ENV=production \
        PCLOUD_ACCESS_MODE="$ACCESS_MODE" PCLOUD_FILES_HOST="$FILES_HOST" PCLOUD_PUBLIC_ORIGIN="$PUBLIC_ORIGIN" \
        PCLOUD_DATA_ROOT="$(native "$DATA")" PYTHONPATH="$(native "$INSTALL_ROOT/src")" \
        HOME="$(native "$INSTALL_ROOT")" PATH=/usr/bin:/bin "$RUNPY" "$@"
}
chmod 0755 "$INSTALL_ROOT/src" "$INSTALL_ROOT/migrations" "$RELEASES" 2>/dev/null || true

run_pcloud -m pcloud.init || fail "initialization failed" 5
if [ ! -e "$DATA/keys/master.1.key" ]; then
    run_pcloud - <<'PY' || fail "key provisioning failed" 5
from pcloud.config import load_config
from pcloud.keys import KeyStore
cfg = load_config()
keys = KeyStore(cfg.data_root / "keys")
keys.ensure_test_key(1)
keys.load(keys.active_key_id())
print("key_id", keys.active_key_id())
PY
fi

auth_ready=$(run_pcloud - <<'PY'
from pcloud.config import load_config
from pcloud.db.engine import Database
from pcloud.auth.service import AuthService
cfg = load_config()
db = Database("files", cfg.files_db).start()
try:
    print("1" if AuthService(cfg, db, verifier=None).initialized() else "0")
finally:
    db.close()
PY
) || fail "cannot inspect authentication state" 5
if [ "$auth_ready" != "1" ]; then
    [ -n "$PASSWORD_FILE" ] || fail "authentication not initialized; supply --password-file" 4
    [ -f "$PASSWORD_FILE" ] || fail "password file not found" 4
    { cat "$PASSWORD_FILE"; cat "$PASSWORD_FILE"; } | run_pcloud -m pcloud.auth.cli init || fail "password init failed" 5
fi

mkdir -p "$UNIT_DIR" || fail "cannot create unit directory" 5
cat > "$UNIT_DIR/pcloud.service" <<UNIT || fail "cannot write systemd unit" 5
[Unit]
Description=pcloud project file service (CLOUD-01)
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$INSTALL_ROOT
Environment=PYTHONPATH=$INSTALL_ROOT/src
EnvironmentFile=$ENVFILE
EnvironmentFile=-$SECRETS
ExecStart=$RUNPY -m uvicorn pcloud.main:create_app --factory --host 127.0.0.1 --port 18080 --workers 1 --log-level warning
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
MemoryHigh=220M
MemoryMax=320M
OOMScoreAdjust=300
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DATA
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "$UNIT_DIR/pcloud.service" 2>/dev/null || true

if [ "$SKIP_START" -eq 0 ]; then
    "$SYSTEMCTL_CMD" daemon-reload || fail "daemon-reload failed" 5
    "$SYSTEMCTL_CMD" start pcloud.service || fail "service start failed" 5
    STARTED=1
    HEALTH_OK=0
    for _attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        if "$CURL_CMD" -fsS -H "Host: $FILES_HOST" http://127.0.0.1:18080/health >/dev/null 2>&1; then
            HEALTH_OK=1
            break
        fi
        sleep 1
    done
    [ "$HEALTH_OK" -eq 1 ] || fail "health check failed" 5
fi

"$RUNUSER_CMD" -u "$SERVICE_USER" -- env PCLOUD_ENV=production PCLOUD_ACCESS_MODE="$ACCESS_MODE" \
    PCLOUD_FILES_HOST="$FILES_HOST" PCLOUD_PUBLIC_ORIGIN="$PUBLIC_ORIGIN" PCLOUD_DATA_ROOT="$(native "$DATA")" \
    PYTHONPATH="$(native "$INSTALL_ROOT/src")" PCLOUD_SECRET_TURNSTILE_SECRET="$TURNSTILE_SECRET" \
    PCLOUD_TURNSTILE_SITE_KEY="$TURNSTILE_SITEKEY" PATH=/usr/bin:/bin \
    "$RUNPY" "$(native "$RELEASES/$VERSION/deploy/cloud01/diagnose.py")" || fail "diagnose failed" 5

if [ "$ENABLE_AUTOSTART" -eq 1 ]; then
    "$SYSTEMCTL_CMD" enable pcloud.service || fail "enable autostart failed" 5
fi

echo "DEPLOY_OK: root=$INSTALL_ROOT release=$VERSION access_mode=$ACCESS_MODE project_api=disabled autostart=$ENABLE_AUTOSTART"
