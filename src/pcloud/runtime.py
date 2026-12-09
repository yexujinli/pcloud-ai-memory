"""Runtime gate: the application must actually load SQLite >= 3.51.3.

The gate always reads the real library version used by the interpreter
(``sqlite3.sqlite_version``). There is no channel that can report a higher
version than the loaded library.

A test-only fault injector (``PCLOUD_TEST_FORCE_OLD_SQLITE``) can only *lower*
the effective version, i.e. it can make an otherwise compliant runtime fail; it
can never make an unqualified library pass. Evidence records both the actual
and the effective (possibly simulated) version.
"""

from __future__ import annotations

import os
import platform
import re
import sqlite3
import sys
from typing import Mapping

MIN_SQLITE_VERSION = (3, 51, 3)
_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?$")


class RuntimeGateError(RuntimeError):
    """Raised when the runtime does not satisfy the SQLite requirement."""


def version_tuple(raw: str) -> tuple[int, int, int]:
    match = _VERSION_RE.fullmatch(raw.strip())
    if not match:
        raise RuntimeGateError(f"cannot parse SQLite version: {raw!r}")
    major, minor, patch = (int(part) for part in match.groups()[:3])
    return major, minor, patch


def version_ok(raw: str, minimum: tuple[int, int, int] = MIN_SQLITE_VERSION) -> bool:
    return version_tuple(raw) >= minimum


def detect_sqlite_version(environ: Mapping[str, str] | None = None) -> str:
    """Return the version of the SQLite library actually loaded by this process.

    ``environ`` is accepted for API compatibility but no environment value can
    change what is returned; the real module version is the only source.
    """
    del environ
    return sqlite3.sqlite_version


def _forced_ceiling(environ: Mapping[str, str] | None) -> str | None:
    """Test-only fault injector: returns a version ceiling or None.

    Honoured only when PCLOUD_TEST_MODE=1 and the environment is development or
    test. The value is treated as a ceiling: effective = min(actual, ceiling).
    """
    env = dict(os.environ if environ is None else environ)
    if env.get("PCLOUD_TEST_MODE") != "1":
        return None
    if (env.get("PCLOUD_ENV") or "development").lower() not in {"development", "test"}:
        return None
    forced = (env.get("PCLOUD_TEST_FORCE_OLD_SQLITE") or "").strip() or None
    if forced is not None:
        version_tuple(forced)
    return forced


def evidence(actual: str | None = None, environ: Mapping[str, str] | None = None) -> dict[str, object]:
    actual_version = actual if actual is not None else detect_sqlite_version()
    ceiling = _forced_ceiling(environ)
    effective = actual_version
    if ceiling is not None and version_tuple(ceiling) < version_tuple(actual_version):
        effective = ceiling
    simulated = effective != actual_version
    return {
        "python_version": sys.version.split()[0],
        "python_implementation": platform.python_implementation(),
        "python_executable": sys.executable,
        "sqlite_module_file": getattr(sqlite3, "__file__", None),
        "actual_sqlite_version": actual_version,
        "effective_sqlite_version": effective,
        "simulated": simulated,
        "forced_ceiling": ceiling,
        "sqlite_required_min": list(MIN_SQLITE_VERSION),
        "platform": platform.platform(),
        "policy": "actual sqlite_version must be >= 3.51.3; injector can only lower the ceiling",
    }


def gate(actual: str | None = None, environ: Mapping[str, str] | None = None) -> dict[str, object]:
    info = evidence(actual=actual, environ=environ)
    actual_version = str(info["actual_sqlite_version"])
    effective = str(info["effective_sqlite_version"])
    if not version_ok(actual_version):
        raise RuntimeGateError(
            f"actual SQLite {actual_version} is below the required minimum "
            f"{'.'.join(map(str, MIN_SQLITE_VERSION))}"
        )
    if not version_ok(effective):
        raise RuntimeGateError(
            f"simulated SQLite ceiling {effective} is below the required minimum "
            f"(actual {actual_version})"
        )
    return info


__all__ = [
    "MIN_SQLITE_VERSION",
    "RuntimeGateError",
    "detect_sqlite_version",
    "evidence",
    "gate",
    "version_ok",
    "version_tuple",
]
