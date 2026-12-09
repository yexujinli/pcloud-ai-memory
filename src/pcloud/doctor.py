"""Read-only local diagnostics (R04).

``python -m pcloud.doctor`` never creates directories, never writes logs and
never runs migrations. It opens existing databases with ``mode=ro`` and reports
``not_initialized`` when the files are missing. Initialization is a separate,
explicit command: ``python -m pcloud.init``.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from . import runtime
from .config import Config, ConfigError, load_config
from .db.migrations import load_migrations


def _ro_connect(path: Path) -> sqlite3.Connection:
    """Open an existing database read-only via a properly encoded file URI.

    ``Path.as_uri()`` percent-encodes ``#``/``%``/Unicode so a legal filename can
    never be split into SQLite URI query/fragment parts. No fallback connection
    is attempted when this fails.
    """
    uri = path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def _inspect_db(path: Path, migrations_dir: Path) -> dict[str, object]:
    if not path.exists():
        return {"status": "not_initialized", "path": str(path)}
    expected = load_migrations(migrations_dir)[-1].version
    try:
        conn = _ro_connect(path)
    except sqlite3.Error as exc:
        return {"status": "open_failed", "path": str(path), "error": type(exc).__name__}
    try:
        row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
        schema_version = int(row["v"] or 0)
        quota = [
            {key: item[key] for key in item.keys()}
            for item in conn.execute(
                "SELECT scope, quota_bytes, used_bytes, reserved_bytes FROM quota"
            )
        ]
        journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
        status = "ok" if schema_version == expected else "pending_or_ahead"
        aux = sorted(p.name for p in path.parent.glob(path.name + "-*"))
        return {
            "status": status,
            "path": str(path),
            "schema_version": schema_version,
            "migrations_expected": expected,
            "journal_mode": journal,
            "aux_files": aux,
            "quota": quota,
        }
    except sqlite3.Error as exc:
        return {"status": "query_failed", "path": str(path), "error": type(exc).__name__}
    finally:
        conn.close()


def build_report(cfg: Config) -> dict[str, object]:
    info = runtime.evidence()
    actual = str(info["actual_sqlite_version"])
    ok_runtime = runtime.version_ok(actual)
    files_dir = cfg.project_root / "migrations" / "files"
    memory_dir = cfg.project_root / "migrations" / "memory"
    files_report = _inspect_db(cfg.files_db, files_dir)
    memory_report = _inspect_db(cfg.memory_db, memory_dir)
    initialized = files_report["status"] == "ok" and memory_report["status"] == "ok"
    report = {
        "ok": bool(ok_runtime and initialized),
        "mode": "read-only",
        "readonly_contract": (
            "logical read-only: no directories, logs, migrations or business rows are written; "
            "reading a WAL database may create or reuse -wal/-shm auxiliary files"
        ),
        "env": cfg.env,
        "data_root": str(cfg.data_root),
        "runtime": info,
        "files_db": files_report,
        "memory_db": memory_report,
        "limits": {
            "file_quota_bytes": 6_000_000_000,
            "ai_quota_bytes": 9_000_000_000,
            "max_file_bytes": 2_000_000_000,
            "debug_max_upload_bytes": cfg.debug_max_upload_bytes,
            "retention_ms": 259_200_000,
            "upload_idle_ms": 3_600_000,
            "reauth_window_ms": 300_000,
        },
        "hint": "run 'python -m pcloud.init' to create/migrate local data",
    }
    if not ok_runtime:
        report["error"] = f"actual SQLite {actual} is below 3.51.3"
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="pcloud logical read-only diagnostics (no migrations/logs/business writes; WAL may create -wal/-shm)"
    )
    parser.add_argument("--data-root", help="override PCLOUD_DATA_ROOT (must stay inside the project)")
    args = parser.parse_args(argv)
    import os

    environ = dict(os.environ)
    if args.data_root:
        environ["PCLOUD_DATA_ROOT"] = args.data_root
    try:
        cfg = load_config(environ)
        report = build_report(cfg)
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
        return 0 if report["ok"] else 2
    except (ConfigError, runtime.RuntimeGateError) as exc:
        print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}, ensure_ascii=False, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
