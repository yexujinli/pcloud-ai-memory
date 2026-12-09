"""Storage-layer errors (DEV-02)."""

from __future__ import annotations


class StorageError(RuntimeError):
    """Base class for storage primitives."""


class QuotaError(StorageError):
    pass


class QuotaExceeded(QuotaError):
    pass


class ReservationConflict(QuotaError):
    pass


class ReservationStateError(QuotaError):
    pass


class PhysicalSpaceError(StorageError):
    pass


class ObjectNotFound(StorageError):
    pass


class ObjectStateError(StorageError):
    pass


class IntentStateError(StorageError):
    pass


class PublishError(StorageError):
    pass


class LeaseError(StorageError):
    pass


class ReclaimError(StorageError):
    pass


class EncIdConflict(StorageError):
    pass


class ShortWriteError(StorageError):
    """A sink accepted fewer bytes and made no progress."""


class StoreBusy(StorageError):
    """Another writer instance already holds the data-root lock."""


__all__ = [
    "EncIdConflict",
    "IntentStateError",
    "LeaseError",
    "ObjectNotFound",
    "ObjectStateError",
    "PhysicalSpaceError",
    "PublishError",
    "QuotaError",
    "QuotaExceeded",
    "ReclaimError",
    "ReservationConflict",
    "ReservationStateError",
    "ShortWriteError",
    "StorageError",
    "StoreBusy",
]
