"""Global physical admission across both logical scopes (DEV-02 §10).

The Windows adapter reads the volume available bytes. ``inode`` has no exact
Windows equivalent and is reported as ``None`` rather than fabricated. Linux
statvfs/f_bavail remains a target-platform contract to re-verify.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

GIB = 1024**3
WARN_BELOW = 4 * GIB
RESERVE_FLOOR = 3 * GIB
HARD_FLOOR = 2 * GIB


class DiskAdapter(Protocol):
    def free_bytes(self, path: Path) -> int: ...

    def inode_free(self, path: Path) -> int | None: ...


class LocalDiskAdapter:
    def free_bytes(self, path: Path) -> int:
        return int(shutil.disk_usage(str(path)).free)

    def inode_free(self, path: Path) -> int | None:
        return None  # no equivalent in the Windows API; never invented


class FakeDiskAdapter:
    def __init__(self, free: int, inode_free: int | None = None) -> None:
        self.free = int(free)
        self.inode = inode_free

    def free_bytes(self, path: Path) -> int:
        return self.free

    def inode_free(self, path: Path) -> int | None:
        return self.inode


@dataclass(frozen=True)
class Decision:
    allowed: bool
    warn: bool
    reason: str
    free: int
    commitments: int
    effective_free: int
    required: int


@dataclass(frozen=True)
class PhysicalAdmission:
    adapter: DiskAdapter
    path: Path

    def check(self, required_bytes: int, commitments_bytes: int) -> Decision:
        free = self.adapter.free_bytes(self.path)
        effective = max(0, free - commitments_bytes)
        if required_bytes < 0:
            return Decision(False, True, "negative_required", free, commitments_bytes, effective, required_bytes)
        if free < HARD_FLOOR:
            return Decision(False, True, "hard_floor_below_2GiB", free, commitments_bytes, effective, required_bytes)
        if effective - required_bytes < RESERVE_FLOOR:
            return Decision(False, True, "would_cross_reserve_floor_3GiB", free, commitments_bytes, effective, required_bytes)
        warn = free < WARN_BELOW or (effective - required_bytes) < WARN_BELOW
        return Decision(True, warn, "ok" if not warn else "warning_low_space", free, commitments_bytes, effective, required_bytes)


class PhysicalCoordinator:
    """Process-wide coordinator: check admission and register the promise under one lock."""

    def __init__(self, admission: PhysicalAdmission, commitments_provider, lock=None) -> None:
        import threading

        from .errors import PhysicalSpaceError

        self.admission = admission
        self.commitments_provider = commitments_provider
        self._lock = lock or threading.Lock()
        self._PhysicalSpaceError = PhysicalSpaceError

    def commitments(self) -> int:
        return int(self.commitments_provider())

    def admit(self, required_bytes: int, reserve):
        with self._lock:
            decision = self.admission.check(required_bytes, self.commitments())
            if not decision.allowed:
                raise self._PhysicalSpaceError(
                    f"{decision.reason}: free={decision.free} effective={decision.effective_free}"
                )
            return reserve()

    def recheck(self, progress: int = 0):
        """Re-check with already-written bytes subtracted from the promise.

        ``progress`` is ciphertext already on disk for the reservation being
        written; its bytes are reflected in ``free`` already, so leaving the
        full promise in ``commitments`` would count them twice.
        """
        with self._lock:
            commitments = max(0, self.commitments() - max(0, int(progress)))
            return self.admission.check(0, commitments)


__all__ = [
    "DiskAdapter",
    "Decision",
    "FakeDiskAdapter",
    "HARD_FLOOR",
    "LocalDiskAdapter",
    "PhysicalAdmission",
    "PhysicalCoordinator",
    "RESERVE_FLOOR",
    "WARN_BELOW",
]
