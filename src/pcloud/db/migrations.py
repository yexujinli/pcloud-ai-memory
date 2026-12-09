"""Forward-only migration runner with fixed order and checksums.

Rules implemented here:
- migrations are discovered from a directory as NNNN_name.sql and applied in
  numeric order;
- each applied migration is recorded with its SHA-256 checksum and UTC ms;
- re-running applies nothing again and never resets existing rows;
- a tampered migration file or a database schema newer than the code fails
  closed instead of silently continuing;
- a failing migration leaves no schema_migrations row and no half-applied
  structure (whole script + record run in one BEGIN IMMEDIATE ... COMMIT).
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from .engine import Database, DatabaseError

_FILENAME_RE = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")

SCHEMA_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at_ms INTEGER NOT NULL CHECK (applied_at_ms >= 0)
) STRICT
"""


class MigrationError(RuntimeError):
    """Migration discovery, checksum or application failure."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    checksum: str
    path: Path
    sql: str


def load_migrations(directory: Path) -> list[Migration]:
    directory = Path(directory)
    if not directory.is_dir():
        raise MigrationError(f"migration directory missing: {directory}")
    migrations: list[Migration] = []
    seen: dict[int, str] = {}
    for path in sorted(directory.iterdir()):
        if path.suffix.lower() != ".sql":
            continue
        match = _FILENAME_RE.fullmatch(path.name)
        if not match:
            raise MigrationError(f"bad migration filename: {path.name}")
        version = int(match.group(1))
        name = match.group(2)
        if version in seen:
            raise MigrationError(f"duplicate migration version {version}")
        raw = path.read_bytes()
        try:
            sql = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MigrationError(f"migration is not UTF-8: {path.name}") from exc
        if not sql.strip():
            raise MigrationError(f"empty migration: {path.name}")
        seen[version] = path.name
        migrations.append(
            Migration(
                version=version,
                name=name,
                checksum=hashlib.sha256(raw).hexdigest(),
                path=path,
                sql=sql,
            )
        )
    if not migrations:
        raise MigrationError(f"no migrations found in {directory}")
    versions = [m.version for m in migrations]
    if versions != sorted(versions) or len(set(versions)) != len(versions):
        raise MigrationError("migrations must have strictly increasing versions")
    return migrations


def _now_ms() -> int:
    return int(time.time() * 1000)


def _apply_one(db: Database, migration: Migration) -> None:
    script = (
        "BEGIN IMMEDIATE;\n"
        + migration.sql
        + "\nINSERT INTO schema_migrations (version, name, checksum, applied_at_ms) VALUES ("
        + f"{migration.version}, '{migration.name}', '{migration.checksum}', {_now_ms()});\n"
        + "COMMIT;"
    )
    db.run_script(script)
    check = db.query_one("SELECT version FROM schema_migrations WHERE version = ?", (migration.version,))
    if check is None:
        raise MigrationError(f"migration {migration.version} was not recorded after apply")


def run_migrations(db: Database, directory: Path) -> dict[str, object]:
    """Apply pending migrations; return a summary. Raises MigrationError on any mismatch."""
    migrations = load_migrations(directory)
    known = {m.version: m for m in migrations}
    code_max = migrations[-1].version

    db.execute(SCHEMA_TABLE_SQL)
    rows = db.query_all("SELECT version, name, checksum FROM schema_migrations ORDER BY version")
    applied = {int(row["version"]): row for row in rows}

    if applied and max(applied) > code_max:
        raise MigrationError(
            f"database schema version {max(applied)} is newer than code schema version {code_max}"
        )

    for version, row in applied.items():
        expected = known.get(version)
        if expected is None:
            raise MigrationError(f"database has unknown applied migration {version}")
        if row["checksum"] != expected.checksum:
            raise MigrationError(
                f"checksum mismatch for migration {version} ({expected.name}): file was modified after apply"
            )

    newly_applied: list[int] = []
    for migration in migrations:
        if migration.version in applied:
            continue
        try:
            _apply_one(db, migration)
        except (sqlite3.Error, DatabaseError, MigrationError) as exc:
            raise MigrationError(f"migration {migration.version} failed: {exc}") from exc
        newly_applied.append(migration.version)

    return {
        "directory": str(directory),
        "current_version": code_max,
        "migrations": len(migrations),
        "applied_now": newly_applied,
        "already_applied": sorted(applied),
    }


__all__ = [
    "Migration",
    "MigrationError",
    "SCHEMA_TABLE_SQL",
    "load_migrations",
    "run_migrations",
]
