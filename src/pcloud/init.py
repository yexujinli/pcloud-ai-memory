"""Explicit local initialization: directories, logs, databases and migrations.

This is the only DEV-01 entry point that creates local state. ``doctor`` stays
read-only; ``main`` performs the same initialization automatically at startup.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import runtime
from .config import ConfigError, ensure_local_dirs, load_config
from .db.engine import Database
from .db.migrations import MigrationError, run_migrations
from .observability.logging import close_logging, configure_logging, get_logger


def initialize(cfg) -> dict[str, object]:
    runtime_info = runtime.gate()  # before any local side effect
    created = [str(path) for path in ensure_local_dirs(cfg)]
    configure_logging(cfg)
    ops = get_logger("ops")
    files_db = Database("files", cfg.files_db)
    memory_db = Database("ai", cfg.memory_db)
    close_errors: list[str] = []
    try:
        files_db.start()
        memory_db.start()
        files_summary = run_migrations(files_db, cfg.project_root / "migrations" / "files")
        memory_summary = run_migrations(memory_db, cfg.project_root / "migrations" / "memory")
        ops.info(
            "init_complete",
            extra={
                "component": "init",
                "action": "init",
                "result": "ok",
                "actual_sqlite_version": runtime_info["actual_sqlite_version"],
                "schema_files": files_summary["current_version"],
                "schema_memory": memory_summary["current_version"],
            },
        )
        return {
            "ok": True,
            "created_dirs": created,
            "files_db": files_summary,
            "memory_db": memory_summary,
        }
    finally:
        for db in (files_db, memory_db):
            try:
                db.close()
            except BaseException as exc:  # noqa: BLE001 - reported below
                close_errors.append(f"{db.name}: {type(exc).__name__}: {exc}")
        close_logging()
        if close_errors and sys.exc_info()[0] is None:
            raise RuntimeError("; ".join(close_errors))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="initialize local pcloud data (writes)")
    parser.add_argument("--data-root", help="override PCLOUD_DATA_ROOT (must stay inside the project)")
    args = parser.parse_args(argv)
    import os

    environ = dict(os.environ)
    if args.data_root:
        environ["PCLOUD_DATA_ROOT"] = args.data_root
    try:
        cfg = load_config(environ)
        report = initialize(cfg)
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
        return 0
    except (ConfigError, runtime.RuntimeGateError, MigrationError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}, ensure_ascii=False, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
