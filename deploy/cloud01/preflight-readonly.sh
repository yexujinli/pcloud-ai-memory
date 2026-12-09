#!/bin/sh
# CLOUD-01 read-only preflight. Critical failures exit non-zero (F07).
# Nothing is written. PREFLIGHT_ROOT overrides the deployment-presence checks
# for isolated verification only.
set -u
ROOT="${PREFLIGHT_ROOT:-/srv/pcloud}"
ETC="${PREFLIGHT_ETC:-/etc/pcloud}"
PYTHON="${PCLOUD_PYTHON:-python3}"
FAILS=0
WARNS=0

fail() { echo "PREFLIGHT_FAIL: $1"; FAILS=$((FAILS + 1)); }
warn() { echo "PREFLIGHT_WARN: $1"; WARNS=$((WARNS + 1)); }
have() { command -v "$1" >/dev/null 2>&1; }

echo "== system =="
if have uname; then uname -a; else warn "uname unavailable"; fi
if have nproc; then echo "cpus=$(nproc)"; else warn "nproc unavailable"; fi
if have free; then free -m; else warn "free unavailable"; fi
if have df; then df -h / 2>/dev/null || true; else warn "df unavailable"; fi

echo "== python/sqlite =="
if ! have "$PYTHON" && [ ! -x "$PYTHON" ]; then
    fail "selected interpreter not found: $PYTHON"
else
    "$PYTHON" -V || fail "selected interpreter -V failed"
    if ! "$PYTHON" - <<'PY'
import sqlite3, sys
version = sqlite3.sqlite_version
parts = tuple(int(x) for x in version.split(".")[:3])
print("sqlite=" + version)
if parts < (3, 51, 3):
    sys.exit(1)
PY
    then
        fail "sqlite below 3.51.3 or sqlite check failed"
    fi
fi

echo "== ports =="
if ! have ss; then
    fail "ss unavailable; cannot verify port 18080"
else
    if ! SS_OUT=$(ss -ltn 2>/dev/null); then
        fail "ss query failed; port state unknown"
    elif printf '%s\n' "$SS_OUT" | grep -Eq ':(18080)[[:space:]]'; then
        fail "port 18080 already listening"
    else
        echo "18080 free (ss query succeeded)"
    fi
fi

echo "== existing deployment =="
for p in "$ROOT" "$ETC/pcloud.env" /etc/systemd/system/pcloud.service; do
    if [ -e "$p" ]; then echo "PRESENT $p"; warn "existing resource: $p"; else echo "ABSENT $p"; fi
done

echo "== services =="
if have systemctl; then
    systemctl list-units --type=service --no-pager 2>/dev/null | grep -Ei 'nginx|caddy|cloudflared|pcloud' || echo "no related units"
else
    warn "systemctl unavailable"
fi

if [ "$FAILS" -gt 0 ]; then
    echo "PREFLIGHT_RESULT: FAIL ($FAILS critical, $WARNS warnings)"
    exit 1
fi
echo "PREFLIGHT_RESULT: PASS (0 critical, $WARNS warnings)"
