#!/bin/sh
# CLOUD-01 rollback / first-install withdrawal.
# History is parsed as data (never sourced). First install with no PREVIOUS:
# stop the newly started service and keep all data/keys/logs/releases.
set -u
INSTALL_ROOT="${PCLOUD_INSTALL_ROOT:-/srv/pcloud}"
SYSTEMCTL_CMD="${PCLOUD_SYSTEMCTL:-systemctl}"
TEST_MODE="${PCLOUD_ROLLBACK_TEST:-0}"
while [ $# -gt 0 ]; do
    case "$1" in
        --install-root) INSTALL_ROOT="$2"; shift 2 ;;
        --test-mode) TEST_MODE=1; shift ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
DATA="$INSTALL_ROOT/data"
HISTORY="$INSTALL_ROOT/.deploy-history"
RELEASES="$INSTALL_ROOT/releases"
[ -d "$HISTORY" ] && [ -n "$(ls -A "$HISTORY" 2>/dev/null)" ] || { echo "ROLLBACK_REFUSED: no history" >&2; exit 3; }
LATEST=$(ls -1 "$HISTORY" | sort | tail -n 1)
PREVIOUS=""
RELEASE=""
while IFS='=' read -r key value; do
    case "$key" in
        PREVIOUS) PREVIOUS="$value" ;;
        RELEASE) RELEASE="$value" ;;
    esac
done < "$HISTORY/$LATEST"
PREVIOUS=$(printf '%s' "$PREVIOUS" | tr -d '\r')
RELEASE=$(printf '%s' "$RELEASE" | tr -d '\r')
case "$PREVIOUS" in
    '') : ;;
    "$RELEASES"/*) : ;;
    *) echo "ROLLBACK_REFUSED: previous path outside releases" >&2; exit 3 ;;
esac

if [ -z "$PREVIOUS" ]; then
    if [ "$TEST_MODE" -eq 1 ]; then
        "$SYSTEMCTL_CMD" stop pcloud.service >/dev/null 2>&1 || true
    else
        "$SYSTEMCTL_CMD" stop pcloud.service || { echo "WITHDRAW_FAILED: cannot stop service" >&2; exit 5; }
    fi
    echo "ROLLBACK_OK: first-install withdrawal; service stopped; data kept at $DATA; releases kept"
    exit 6
fi

[ -d "$PREVIOUS/src" ] && [ -d "$PREVIOUS/migrations" ] || { echo "ROLLBACK_REFUSED: previous release incomplete" >&2; exit 3; }
rm -rf "$INSTALL_ROOT/src" "$INSTALL_ROOT/migrations" || { echo "ROLLBACK_FAILED: cannot replace code" >&2; exit 5; }
cp -a "$PREVIOUS/src" "$INSTALL_ROOT/src" || exit 5
cp -a "$PREVIOUS/migrations" "$INSTALL_ROOT/migrations" || exit 5
[ "$TEST_MODE" -eq 1 ] || "$SYSTEMCTL_CMD" restart pcloud.service || { echo "ROLLBACK_FAILED: restart failed" >&2; exit 5; }
echo "ROLLBACK_OK: switched to $PREVIOUS; data kept at $DATA"
