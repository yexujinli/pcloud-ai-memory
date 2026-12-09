"""Explicit local password initialization CLI.

Usage:
    python -m pcloud.auth.cli init

The password is read with a hidden prompt and never accepted from argv, a URL,
a log line or an environment variable. Re-running against an initialized files
database is refused; concurrent initialization is serialized by SQLite's
primary key and only one process can succeed.
"""

from __future__ import annotations

import getpass
import sys

from .. import runtime
from ..config import ensure_local_dirs, load_config
from ..db.engine import Database
from ..db.migrations import run_migrations
from .service import AuthFailure, AuthService


def _open_db(cfg):
    db = Database("files", cfg.files_db).start()
    run_migrations(db, cfg.project_root / "migrations" / "files")
    return db


def _read_secret(prompt: str) -> str:
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    # Non-interactive automation only: no echo is possible over a pipe, and the
    # value is never placed on argv or in a log. Interactive use always takes
    # the hidden getpass path.
    sys.stderr.write(prompt + "\n")
    return sys.stdin.readline().rstrip("\n")


def init() -> int:
    cfg = load_config()
    info = runtime.gate()
    ensure_local_dirs(cfg)
    db = _open_db(cfg)
    try:
        auth = AuthService(cfg, db, verifier=None)
        if auth.initialized():
            print("已初始化：拒绝覆盖现有凭据。", file=sys.stderr)
            return 2
        first = _read_secret("新密码（隐藏输入）: ")
        second = _read_secret("再次输入新密码: ")
        if first != second:
            print("两次输入不一致。", file=sys.stderr)
            return 2
        try:
            auth.initialize_password(first)
        except AuthFailure as exc:
            print(f"初始化失败：{exc.code}", file=sys.stderr)
            return 2
        print("已初始化单人密码凭据；未记录密码或哈希。SQLite", info["actual_sqlite_version"])
        return 0
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["init"]:
        return init()
    print("用法: python -m pcloud.auth.cli init", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
