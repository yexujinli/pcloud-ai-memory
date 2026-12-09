#!/bin/sh
# CLOUD-01 project-owned runtime provisioning (does NOT replace system Python).
# Source: a pinned python-build-standalone "install_only" build for
# x86_64-unknown-linux-gnu. The exact asset URL and SHA-256 must be pinned for
# the selected release; this script fails closed unless the loaded SQLite meets
# the project requirement (>= 3.51.3).
set -u
ASSET_URL=""; EXPECT_SHA=""; DEST=""; FROM_FILE=""; NO_VENV=0
CURL_CMD="${PCLOUD_CURL:-curl}"
BOOT_PYTHON="${PCLOUD_BOOT_PYTHON:-${PCLOUD_PYTHON:-python3}}"
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
if command -v cygpath >/dev/null 2>&1; then BOOT_PYTHON=$(cygpath -w "$BOOT_PYTHON"); fi
while [ $# -gt 0 ]; do
    case "$1" in
        --asset-url) ASSET_URL="$2"; shift 2 ;;
        --sha256) EXPECT_SHA="$2"; shift 2 ;;
        --dest) DEST="$2"; shift 2 ;;
        --from-file) FROM_FILE="$2"; shift 2 ;;
        --no-venv) NO_VENV=1; shift ;;
        *) echo "usage: provision-runtime.sh --dest DIR --sha256 HEX (--asset-url URL | --from-file FILE) [--no-venv]" >&2; exit 2 ;;
    esac
done
[ -n "$DEST" ] && [ -n "$EXPECT_SHA" ] || { echo "RUNTIME_FAILED: --dest and --sha256 are required" >&2; exit 2; }
mkdir -p "$DEST/downloads" || exit 2
ARCHIVE="$DEST/downloads/runtime.tar.gz"
if [ -n "$FROM_FILE" ]; then
    cp "$FROM_FILE" "$ARCHIVE" || { echo "RUNTIME_FAILED: cannot copy local runtime" >&2; exit 2; }
else
    [ -n "$ASSET_URL" ] || { echo "RUNTIME_FAILED: --asset-url or --from-file required" >&2; exit 2; }
    "$CURL_CMD" -fsSL --retry 2 -o "$ARCHIVE" "$ASSET_URL" || { echo "RUNTIME_FAILED: download failed" >&2; exit 2; }
fi
ACTUAL=$(PYTHONIOENCODING=utf-8 "$BOOT_PYTHON" -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$ARCHIVE") || exit 2
[ "$ACTUAL" = "$EXPECT_SHA" ] || { echo "RUNTIME_FAILED: sha256 mismatch" >&2; exit 2; }
mkdir -p "$DEST/python" || exit 2
if command -v tar >/dev/null 2>&1; then
    tar -xzf "$ARCHIVE" -C "$DEST/python" || { echo "RUNTIME_FAILED: extract failed" >&2; exit 2; }
else
    "$BOOT_PYTHON" - "$(native "$ARCHIVE")" "$(native "$DEST/python")" <<'PY' || { echo "RUNTIME_FAILED: extract failed" >&2; exit 2; }
import os, sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as archive:
    try:
        archive.extractall(sys.argv[2], filter="tar")
    except TypeError:
        archive.extractall(sys.argv[2])
PY
fi
PY_BIN=""
for candidate in "$DEST/python/python/bin/python3" "$DEST/python/bin/python3"; do
    if [ -x "$candidate" ]; then PY_BIN="$candidate"; break; fi
done
[ -n "$PY_BIN" ] || { echo "RUNTIME_FAILED: python binary not found" >&2; exit 2; }
VERSION=$("$PY_BIN" -c 'import sqlite3;print(sqlite3.sqlite_version)') || { echo "RUNTIME_FAILED: cannot load sqlite3" >&2; exit 1; }
"$BOOT_PYTHON" -c 'import sys
v=tuple(int(x) for x in sys.argv[1].split(".")[:3])
sys.exit(0 if v >= (3,51,3) else 1)' "$VERSION" || { echo "RUNTIME_FAILED: sqlite=$VERSION below 3.51.3" >&2; exit 1; }
echo "RUNTIME_OK: python=$PY_BIN sqlite=$VERSION"
if [ "$NO_VENV" -eq 0 ]; then
    VENV="${DEST}/venv"
    "$PY_BIN" -m venv "$VENV" || { echo "RUNTIME_FAILED: venv failed" >&2; exit 1; }
    echo "RUNTIME_VENV: $VENV"
fi
