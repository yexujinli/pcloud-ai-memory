"""Single background worker for persistent merge jobs and cleanup."""

from __future__ import annotations

import collections
import threading

from .service import FileService


class FileWorker:
    def __init__(self, service: FileService, interval: float = 0.1, max_errors: int = 20) -> None:
        self.service = service
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.errors: collections.deque[str] = collections.deque(maxlen=max_errors)
        self.error_count = 0
        self.last_error: str | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="pcloud-file-worker", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                if not self.service.process_next():
                    self.service.expire_due()
            except BaseException as exc:  # noqa: BLE001 - worker must survive one bad item
                message = f"{type(exc).__name__}: {exc}"
                self.error_count += 1
                self.last_error = message
                self.errors.append(message)
            self._stop.wait(self.interval)

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            if self._thread.is_alive():
                raise RuntimeError("file worker did not stop")


__all__ = ["FileWorker"]
