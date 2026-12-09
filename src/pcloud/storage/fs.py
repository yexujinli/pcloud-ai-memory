"""Filesystem operations with explicit failure points for tests."""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import BinaryIO


class RootLock:
    """Single-writer lock for one data root (in-process registry + OS file lock)."""

    _registry: set[str] = set()
    _registry_lock = threading.Lock()

    def __init__(self, root: Path) -> None:
        from .errors import StoreBusy

        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
        self.path = root / "writer.lock"
        self._key = os.path.normcase(os.path.abspath(str(self.path)))
        with RootLock._registry_lock:
            if self._key in RootLock._registry:
                raise StoreBusy("data root already has a writer in this process")
            RootLock._registry.add(self._key)
        self._fd = None
        try:
            self._fd = os.open(self.path, os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0), 0o600)
        except BaseException:
            with RootLock._registry_lock:
                RootLock._registry.discard(self._key)
            raise
        try:
            self._acquire()
        except BaseException:
            os.close(self._fd)
            self._fd = None
            with RootLock._registry_lock:
                RootLock._registry.discard(self._key)
            raise StoreBusy("data root is locked by another writer process")

    def _acquire(self) -> None:
        if os.name == "nt":
            import msvcrt

            os.lseek(self._fd, 0, os.SEEK_SET)
            msvcrt.locking(self._fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._fd, fcntl.LOCK_UN)
        finally:
            try:
                os.close(self._fd)
            finally:
                self._fd = None
                with RootLock._registry_lock:
                    RootLock._registry.discard(self._key)


class FileOps:
    def fsync_file(self, handle: BinaryIO) -> None:
        handle.flush()
        os.fsync(handle.fileno())

    def fsync_dir(self, path: Path) -> bool:
        """Best-effort directory durability. Windows: unsupported, reported honestly."""
        if os.name == "nt":
            return False
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return True

    def rename_no_overwrite(self, source: Path, destination: Path) -> None:
        if destination.exists():
            raise FileExistsError(str(destination))
        os.rename(str(source), str(destination))

    def unlink(self, path: Path) -> None:
        os.unlink(str(path))

    def size(self, path: Path) -> int:
        return os.path.getsize(str(path))

    def open_write(self, path: Path) -> BinaryIO:
        return open(str(path), "wb")

    def open_read(self, path: Path) -> BinaryIO:
        return open(str(path), "rb")

    def ensure_dirs(self, *paths: Path) -> None:
        for path in paths:
            path.mkdir(parents=True, exist_ok=True)


__all__ = ["FileOps"]
