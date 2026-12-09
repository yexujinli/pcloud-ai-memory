"""Bounded block stream for downloads using a producer thread and small queue."""

from __future__ import annotations

import queue
import threading
import time
import uuid
from typing import Iterator

BLOCK = 64 * 1024
QUEUE_BLOCKS = 16  # 1 MiB
active_producers: set[int] = set()
retained_streams: list[dict[str, object]] = []


class StreamResources:
    """Exactly-once owner for a plan's lease/slot resources.

    The owner is created as soon as planning succeeds, so a generator that never
    starts cannot strand resources. A join timeout transfers ownership to a
    watchdog instead of releasing while the producer still runs.

    The same owner also tracks a producer that may still be executing inside a
    thread-pool ``next()``. If the async caller is cancelled in that window its
    generator cannot be closed concurrently; ownership is retained and a
    deferred closer releases only after the producer has actually exited.
    """

    def __init__(self, release, *, info: dict[str, object] | None = None) -> None:
        self._release = release
        self._info = dict(info or {})
        self._lock = threading.Lock()
        self._state = "unreleased"
        self._producer_started = threading.Event()
        self._producer_done = threading.Event()
        self._watchdog_started = False
        self.cancel_event = threading.Event()
        self.cleanup_errors: list[dict[str, str]] = []
        self.token = uuid.uuid4().hex

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    @property
    def producer_started(self) -> bool:
        return self._producer_started.is_set()

    @property
    def producer_done(self) -> bool:
        return self._producer_done.is_set()

    def cancel(self) -> None:
        self.cancel_event.set()

    def mark_producer_started(self) -> None:
        self._producer_started.set()

    def mark_producer_done(self) -> None:
        self._producer_done.set()

    def record_cleanup_error(self, exc: BaseException, stage: str) -> None:
        # Keep only a sanitized type/code; never retain response or payload text.
        self.cleanup_errors.append({"stage": stage, "type": type(exc).__name__})

    def release(self) -> None:
        with self._lock:
            if self._state != "unreleased":
                return
            self._state = "released"
        self._release()

    def retain(self) -> None:
        with self._lock:
            if self._state != "unreleased":
                return
            self._state = "retained"
            retained_streams.append({"token": self.token, "at_ms": int(time.time() * 1000), **self._info})
            if len(retained_streams) > 64:
                del retained_streams[:-64]

    def release_retained(self) -> None:
        with self._lock:
            if self._state != "retained":
                return
            self._state = "released"
        retained_streams[:] = [item for item in retained_streams if item.get("token") != self.token]
        self._release()

    def settle_retained(self) -> None:
        """Release retained resources once the tracked producer has exited.

        If the producer has not started, no producer can still be reading. If it
        started but has not exited, a one-shot watchdog waits for its completion
        event and only then releases.
        """
        should_release = False
        start_watchdog = False
        with self._lock:
            if self._state != "retained":
                return
            if not self._producer_started.is_set() or self._producer_done.is_set():
                self._state = "released"
                should_release = True
            elif not self._watchdog_started:
                self._watchdog_started = True
                start_watchdog = True
        if should_release:
            retained_streams[:] = [item for item in retained_streams if item.get("token") != self.token]
            self._release()
            return
        if start_watchdog:
            threading.Thread(
                target=self._wait_and_release, name="pcloud-retained-watchdog", daemon=True,
            ).start()

    def _wait_and_release(self) -> None:
        self._producer_done.wait()
        try:
            self.release_retained()
        except BaseException as exc:  # noqa: BLE001 - recorded for diagnostics
            self.record_cleanup_error(exc, "retained_release")


class _Sink:
    def __init__(self, q: "queue.Queue[bytes | None]", cancel: threading.Event) -> None:
        self.q = q
        self.cancel = cancel

    def write(self, data: bytes) -> int:
        view = memoryview(data)
        while view:
            if self.cancel.is_set():
                raise BrokenPipeError("download consumer cancelled")
            part = view[:BLOCK]
            while True:
                if self.cancel.is_set():
                    raise BrokenPipeError("download consumer cancelled")
                try:
                    self.q.put(bytes(part), timeout=0.2)
                    break
                except queue.Full:
                    continue
            view = view[len(part):]
        return len(data)


def iter_store_range(store, lease_id: str, start: int, length: int, *, resources: StreamResources | None = None,
                     release_resources=None, join_timeout: float = 10.0) -> Iterator[bytes]:
    q: "queue.Queue[bytes | None]" = queue.Queue(maxsize=QUEUE_BLOCKS)
    errors: list[BaseException] = []
    owner = resources or StreamResources(
        release_resources or (lambda: store.release_lease(lease_id)), info={"lease": lease_id}
    )
    sink = _Sink(q, owner.cancel_event)

    def produce() -> None:
        key = threading.get_ident()
        active_producers.add(key)
        try:
            store.stream_lease_range(lease_id, sink, start, length)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            try:
                q.put(None, timeout=5)
            except queue.Full:
                pass
            active_producers.discard(key)
            owner.mark_producer_done()

    owner.mark_producer_started()
    producer = threading.Thread(target=produce, name="pcloud-download-producer", daemon=True)
    try:
        producer.start()
    except BaseException:
        owner.mark_producer_done()
        raise
    try:
        while True:
            if owner.cancel_event.is_set():
                break
            try:
                item = q.get(timeout=30)
            except queue.Empty:
                raise TimeoutError("download producer stalled")
            if item is None:
                break
            yield item
        if errors:
            raise errors[0]
    finally:
        owner.cancel()
        try:
            while True:
                q.get_nowait()
        except queue.Empty:
            pass
        producer.join(join_timeout)
        if producer.is_alive():
            # The producer still owns the lease/slot. Transfer ownership to a
            # watchdog that releases only after the thread actually exits.
            owner.retain()
            owner.settle_retained()
            raise TimeoutError("download producer did not stop; resources retained")
        owner.release()


__all__ = ["iter_store_range"]
