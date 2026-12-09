"""Local key store for DEV-02 test keys.

Only synthetic test master keys are supported in this stage. No key material is
logged, returned by evidence code, or stored in the database. On Windows the
best-effort file mode is recorded honestly: ``chmod`` does not provide POSIX
600 semantics, so the ACL report is evidence, not a guarantee.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Callable, Iterable

KEY_SIZE = 32
KEY_FILE = "master.{key_id}.key"
ACTIVE_FILE = "active_key_id"
REGISTRY_FILE = "key_ids.registry"


class KeyStoreError(RuntimeError):
    pass


class KeyNotFoundError(KeyStoreError):
    pass


class InvalidKeyError(KeyStoreError):
    pass


class KeyStateError(KeyStoreError):
    pass


class KeyStore:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    @property
    def _active_path(self) -> Path:
        return self.root / ACTIVE_FILE

    def key_path(self, key_id: int) -> Path:
        if not 0 <= key_id <= 0xFFFFFFFF:
            raise InvalidKeyError("key_id out of range")
        return self.root / KEY_FILE.format(key_id=key_id)

    def ensure_test_key(self, key_id: int = 1) -> bool:
        """Create a synthetic 32-byte key if absent, using exclusive creation.

        Returns True only for the creator; concurrent creators cannot overwrite
        an existing key file (``O_EXCL``). The active marker is also created
        exclusively, never overwritten here.
        """
        self.root.mkdir(parents=True, exist_ok=True)
        path = self.key_path(key_id)
        if path.exists():
            return False
        if key_id in self.registered_ids():
            raise KeyStateError(
                f"key_id {key_id} was created before and must not be regenerated; restore it from backup"
            )
        material = os.urandom(KEY_SIZE)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
        except FileExistsError:
            return False
        try:
            os.write(fd, material)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self._register_key_id(key_id)
        try:
            marker_fd = os.open(
                self._active_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0),
                0o600,
            )
        except FileExistsError:
            pass
        else:
            try:
                os.write(marker_fd, str(key_id).encode("ascii"))
                os.fsync(marker_fd)
            finally:
                os.close(marker_fd)
        return True

    def registered_ids(self) -> set[int]:
        path = self.root / REGISTRY_FILE
        if not path.exists():
            return set()
        ids: set[int] = set()
        for line in path.read_text(encoding="ascii", errors="replace").splitlines():
            try:
                ids.add(int(line.strip()))
            except ValueError:
                continue
        return ids

    def _register_key_id(self, key_id: int) -> None:
        path = self.root / REGISTRY_FILE
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
        try:
            os.write(fd, f"{key_id}\n".encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)

    def load(self, key_id: int) -> bytes:
        path = self.key_path(key_id)
        if not path.exists():
            raise KeyNotFoundError(f"key_id {key_id} not found")
        material = path.read_bytes()
        if len(material) != KEY_SIZE:
            raise InvalidKeyError(f"key_id {key_id} has invalid length")
        return material

    def list_ids(self) -> list[int]:
        if not self.root.exists():
            return []
        ids = []
        for path in self.root.iterdir():
            name = path.name
            if name.startswith("master.") and name.endswith(".key"):
                try:
                    ids.append(int(name[len("master.") : -len(".key")]))
                except ValueError:
                    continue
        return sorted(ids)

    def set_active(self, key_id: int) -> None:
        self.load(key_id)  # must exist
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.root / f".active.{os.getpid()}.{key_id}"
        with open(tmp, "wb") as handle:
            handle.write(str(key_id).encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self._active_path)

    def active_key_id(self) -> int:
        ids = self.list_ids()
        if not self._active_path.exists():
            raise KeyStateError("active key marker is missing; run init-keys or set_active")
        try:
            value = int(self._active_path.read_text(encoding="ascii").strip())
        except (OSError, ValueError) as exc:
            raise KeyStateError("active key marker is unreadable") from exc
        if value not in ids:
            raise KeyStateError("active key marker points to a missing key")
        return value

    def resolver(self) -> Callable[[int], bytes]:
        def key_for(key_id: int) -> bytes:
            return self.load(key_id)

        return key_for

    def check_retire(self, key_id: int, providers: Iterable[tuple[str, Callable[[int], int]]]) -> dict[str, int]:
        """Return reference counts; a key may retire only when all are zero."""
        references: dict[str, int] = {}
        for name, provider in providers:
            references[name] = int(provider(key_id))
        return references

    def acl_report(self) -> dict[str, object]:
        report: dict[str, object] = {"path": str(self.root), "platform": os.name}
        if os.name == "nt":
            import locale

            try:
                result = subprocess.run(["icacls", str(self.root)], capture_output=True, timeout=10)
                text = (result.stdout or b"").decode(locale.getpreferredencoding(False), errors="replace")
                report["icacls"] = text.strip()[:2000]
                report["icacls_exit"] = result.returncode
            except OSError as exc:
                report["icacls_error"] = type(exc).__name__
            report["contract"] = "Windows ACL best-effort; POSIX 700/600 is a Linux deployment contract"
        else:
            mode = self.root.stat().st_mode & 0o777 if self.root.exists() else None
            report["mode"] = oct(mode) if mode is not None else None
            report["contract"] = "POSIX mode applies on this platform"
        return report


__all__ = [
    "ACTIVE_FILE",
    "KEY_FILE",
    "KEY_SIZE",
    "InvalidKeyError",
    "KeyNotFoundError",
    "KeyStore",
    "KeyStoreError",
]
