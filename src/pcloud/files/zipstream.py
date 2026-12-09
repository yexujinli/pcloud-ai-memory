"""Bounded streaming ZIP producer/consumer (STORED, ZIP64, data descriptors)."""

from __future__ import annotations

import queue
import threading
import zipfile
from typing import Iterator

from .service import FileService, ZipPlan
from .stream import StreamResources

BLOCK = 64 * 1024
QUEUE_BLOCKS = 32  # 2 MiB
active_producers: set[int] = set()
retained_streams: list[dict[str, object]] = []


class _QueueSink:
    def __init__(self, q: "queue.Queue[bytes | None]", cancel: threading.Event) -> None:
        self.q = q
        self.cancel = cancel
        self.total = 0

    def write(self, data: bytes) -> int:
        if isinstance(data, memoryview):
            data = data.tobytes()
        view = memoryview(data)
        while view:
            if self.cancel.is_set():
                raise BrokenPipeError("ZIP consumer cancelled")
            part = view[:BLOCK]
            while True:
                if self.cancel.is_set():
                    raise BrokenPipeError("ZIP consumer cancelled")
                try:
                    self.q.put(bytes(part), timeout=0.2)
                    break
                except queue.Full:
                    continue
            self.total += len(part)
            view = view[len(part):]
        return len(data)

    def tell(self) -> int:
        return self.total

    def flush(self) -> None:
        return None


class ZipStreamer:
    def __init__(self, service: FileService, plan: ZipPlan, *, release_resources=None,
                 resources: StreamResources | None = None) -> None:
        self.service = service
        self.plan = plan
        self._resources = resources or StreamResources(
            release_resources or (lambda: service.release_zip(plan)), info={"kind": "zip"}
        )

    def iter_chunks(self) -> Iterator[bytes]:
        q: "queue.Queue[bytes | None]" = queue.Queue(maxsize=QUEUE_BLOCKS)
        errors: list[BaseException] = []
        sink = _QueueSink(q, self._resources.cancel_event)

        def produce() -> None:
            key = threading.get_ident()
            active_producers.add(key)
            try:
                with zipfile.ZipFile(sink, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
                    for entry in self.plan.entries:
                        info = zipfile.ZipInfo(entry.name, date_time=(1980, 1, 1, 0, 0, 0))
                        info.compress_type = zipfile.ZIP_STORED
                        info.external_attr = 0o600 << 16
                        with zf.open(info, "w") as dest:
                            self.service.stream_zip_entry(entry, dest)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                try:
                    q.put(None, timeout=5)
                except queue.Full:
                    pass
                active_producers.discard(key)
                self._resources.mark_producer_done()

        self._resources.mark_producer_started()
        producer = threading.Thread(target=produce, name="pcloud-zip-producer", daemon=True)
        try:
            producer.start()
        except BaseException:
            self._resources.mark_producer_done()
            raise
        try:
            while True:
                if self._resources.cancel_event.is_set():
                    break
                try:
                    item = q.get(timeout=30)
                except queue.Empty:
                    raise TimeoutError("ZIP producer stalled")
                if item is None:
                    break
                yield item
            if errors:
                raise errors[0]
        finally:
            self._resources.cancel()
            try:
                while True:
                    q.get_nowait()
            except queue.Empty:
                pass
            producer.join(10)
            if producer.is_alive():
                self._resources.retain()
                self._resources.settle_retained()
                raise TimeoutError("ZIP producer did not stop; resources retained")
            self._resources.release()


__all__ = ["ZipStreamer"]
