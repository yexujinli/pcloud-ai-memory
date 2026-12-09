"""One dedicated connection + one serial executor thread per SQLite database.

DEV-01 revision 2 (R02-A/R02-B):
- every public database call gets a finite default start deadline (v0.3: queue
  deadline 5 s); ``DatabaseBusy`` still signals a saturated queue;
- a caller that stops waiting cancels its own not-yet-started task
  (``future.cancel()``); the executor skips cancelled tasks, so a timed-out
  caller can never produce a "late write";
- a task that already started owns its transaction until commit/rollback;
- ``close`` is a retryable state machine: if the bounded queue cannot accept the
  stop sentinel (or the thread does not stop in time), it raises and leaves the
  database closable again; a retried close succeeds once work drains.
"""

from __future__ import annotations

import queue
import sqlite3
import threading
import time
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, TypeVar

T = TypeVar("T")

_PRAGMA_CHECKPOINT_MODES = {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}
_STOP = object()


class DatabaseError(RuntimeError):
    """Database wrapper misuse or lifecycle error."""


class DatabaseBusy(DatabaseError):
    """The bounded queue is full; the caller should retry later (503)."""


class TaskExpired(DatabaseError):
    """A queued task missed its start deadline and was not executed."""


@dataclass(eq=False)
class _Task:
    fn: Callable[[sqlite3.Connection], Any]
    future: Future
    deadline_monotonic: float
    state: str = "queued"


class Database:
    def __init__(
        self,
        name: str,
        path: Path,
        max_queue: int = 32,
        default_start_deadline_s: float = 5.0,
    ) -> None:
        if max_queue < 1:
            raise DatabaseError("max_queue must be >= 1")
        if default_start_deadline_s <= 0:
            raise DatabaseError("default_start_deadline_s must be > 0")
        self.name = name
        self.path = Path(path)
        self.max_queue = max_queue
        self.default_start_deadline_s = default_start_deadline_s
        self._queue: "queue.Queue[Any]" = queue.Queue(maxsize=max_queue)
        self._lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._pending: set[_Task] = set()
        self._thread: threading.Thread | None = None
        self._conn: sqlite3.Connection | None = None
        self._ready = threading.Event()
        self._start_error: BaseException | None = None
        self._accepting = False
        self._closing = False
        self._closed = False
        self._started = False

    # -- lifecycle -----------------------------------------------------
    def start(self) -> "Database":
        if self._started:
            return self
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._thread = threading.Thread(target=self._run, name=f"pcloud-db-{self.name}", daemon=True)
        self._thread.start()
        if not self._ready.wait(10.0):
            raise DatabaseError(f"{self.name}: database thread did not become ready")
        if self._start_error is not None:
            raise DatabaseError(f"{self.name}: {self._start_error}")
        self._started = True
        with self._lock:
            self._accepting = True
        return self

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), isolation_level=None, check_same_thread=True)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=1000")
        conn.execute("PRAGMA cache_size=-4096")
        conn.execute("PRAGMA temp_store=FILE")
        return conn

    def _run(self) -> None:
        try:
            self._conn = self._connect()
        except BaseException as exc:  # pragma: no cover - startup failure path
            self._start_error = exc
            self._ready.set()
            return
        self._ready.set()
        try:
            while True:
                task = self._queue.get()
                if task is _STOP:
                    break
                if not isinstance(task, _Task):
                    continue
                with self._lock:
                    tracked = task in self._pending
                if not tracked:
                    continue
                if task.deadline_monotonic is not None and time.monotonic() > task.deadline_monotonic:
                    self._finish(task, TaskExpired(f"{self.name}: queued task missed its start deadline"))
                    continue
                if not task.future.set_running_or_notify_cancel():
                    with self._lock:
                        self._pending.discard(task)
                    continue
                task.state = "running"
                try:
                    result = task.fn(self._conn)
                    task.future.set_result(result)
                except BaseException as exc:  # noqa: BLE001 - forwarded to caller
                    task.future.set_exception(exc)
                finally:
                    with self._lock:
                        self._pending.discard(task)
        finally:
            self._drain_after_stop()
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None
            with self._lock:
                self._closed = True

    def _finish(self, task: _Task, exc: BaseException) -> None:
        with self._lock:
            self._pending.discard(task)
        if task.future.set_running_or_notify_cancel():
            task.future.set_exception(exc)

    def _drain_after_stop(self) -> None:
        leftovers: list[_Task] = []
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            if isinstance(item, _Task):
                leftovers.append(item)
        with self._lock:
            for task in leftovers:
                self._pending.discard(task)
        for task in leftovers:
            if task.future.set_running_or_notify_cancel():
                task.future.set_exception(DatabaseError(f"{self.name}: closed before task ran"))

    def close(self, timeout: float = 5.0) -> None:
        """Stop the executor; retryable while work is still draining."""
        with self._close_lock:
            if self._closed:
                return
            with self._lock:
                self._accepting = False
                self._closing = True
            stop_queued = False
            deadline = time.monotonic() + timeout
            while True:
                try:
                    self._queue.put_nowait(_STOP)
                    stop_queued = True
                    break
                except queue.Full:
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(0.005)
            if not stop_queued:
                with self._lock:
                    self._closing = False
                raise DatabaseError(f"{self.name}: queue full, close not completed (retry allowed)")
            remaining = max(0.0, deadline - time.monotonic())
            self._thread.join(remaining)
            if self._thread.is_alive():
                with self._lock:
                    self._closing = False
                raise DatabaseError(f"{self.name}: thread did not stop in time (retry allowed)")
            self._started = False
            self._closed = True
            with self._lock:
                leftovers = list(self._pending)
                self._pending.clear()
            for task in leftovers:
                if task.future.set_running_or_notify_cancel():
                    task.future.set_exception(DatabaseError(f"{self.name}: closed before task ran"))

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def thread_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    @property
    def pending(self) -> int:
        with self._lock:
            return len(self._pending)

    # -- execution -----------------------------------------------------
    def submit(
        self,
        fn: Callable[[sqlite3.Connection], T],
        timeout: float | None = None,
        deadline: float | None = None,
    ) -> T:
        """Queue ``fn`` and wait up to ``timeout`` seconds for its result.

        ``deadline`` is an absolute ``time.monotonic()`` start deadline. When
        omitted, the finite default (5 s per v0.3) applies. A caller timeout
        cancels the task only if it has not started; a started transaction keeps
        running and commits/rolls back on the executor.
        """
        if deadline is None:
            deadline = time.monotonic() + self.default_start_deadline_s
        task = _Task(fn=fn, future=Future(), deadline_monotonic=deadline)
        with self._lock:
            if not self._accepting:
                raise DatabaseError(f"{self.name}: database is not accepting work")
            if self._queue.full():
                raise DatabaseBusy(f"{self.name}: queue is full ({self.max_queue})")
            self._pending.add(task)
            try:
                self._queue.put_nowait(task)
            except queue.Full as exc:  # pragma: no cover - guarded by the lock
                self._pending.discard(task)
                raise DatabaseBusy(f"{self.name}: queue is full") from exc
        try:
            return task.future.result(timeout)
        except FutureTimeout:
            task.future.cancel()  # succeeds only when the task has not started
            raise TimeoutError(f"{self.name}: caller wait timed out") from None

    def execute(
        self,
        sql: str,
        params: tuple[Any, ...] = (),
        start_deadline: float | None = None,
    ) -> tuple[int | None, int]:
        def job(conn: sqlite3.Connection) -> tuple[int | None, int]:
            cur = conn.execute(sql, params)
            return cur.lastrowid, cur.rowcount

        return self.submit(job, deadline=start_deadline)

    def run_script(self, script: str, timeout: float = 30.0, start_deadline: float | None = None) -> None:
        """Run a multi-statement script that manages its own transaction."""

        def job(conn: sqlite3.Connection) -> None:
            try:
                conn.executescript(script)
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

        self.submit(job, timeout=timeout, deadline=start_deadline)

    def transaction(
        self,
        fn: Callable[[sqlite3.Connection], T],
        timeout: float = 10.0,
        start_deadline: float | None = None,
    ) -> T:
        def job(conn: sqlite3.Connection) -> T:
            if conn.in_transaction:
                raise DatabaseError("nested transaction is not supported")
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = fn(conn)
                conn.execute("COMMIT")
                return result
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

        return self.submit(job, timeout=timeout, deadline=start_deadline)

    def query_one(
        self, sql: str, params: tuple[Any, ...] = (), start_deadline: float | None = None
    ) -> sqlite3.Row | None:
        return self.submit(lambda conn: conn.execute(sql, params).fetchone(), deadline=start_deadline)

    def query_all(
        self, sql: str, params: tuple[Any, ...] = (), start_deadline: float | None = None
    ) -> list[sqlite3.Row]:
        return self.submit(lambda conn: conn.execute(sql, params).fetchall(), deadline=start_deadline)

    def checkpoint(self, mode: str = "PASSIVE", start_deadline: float | None = None) -> tuple[int, int, int]:
        if mode.upper() not in _PRAGMA_CHECKPOINT_MODES:
            raise DatabaseError(f"unsupported checkpoint mode: {mode}")
        return self.submit(
            lambda conn: tuple(conn.execute(f"PRAGMA wal_checkpoint({mode.upper()})").fetchone()),
            deadline=start_deadline,
        )

    def stats(self, start_deadline: float | None = None) -> dict[str, Any]:
        def job(conn: sqlite3.Connection) -> dict[str, Any]:
            page_count = conn.execute("PRAGMA page_count").fetchone()[0]
            page_size = conn.execute("PRAGMA page_size").fetchone()[0]
            return {
                "path": str(self.path),
                "journal_mode": conn.execute("PRAGMA journal_mode").fetchone()[0],
                "synchronous": conn.execute("PRAGMA synchronous").fetchone()[0],
                "foreign_keys": conn.execute("PRAGMA foreign_keys").fetchone()[0],
                "busy_timeout": conn.execute("PRAGMA busy_timeout").fetchone()[0],
                "page_count": page_count,
                "page_size": page_size,
                "size_bytes": page_count * page_size,
            }

        return self.submit(job, deadline=start_deadline)


def now_ms() -> int:
    return int(time.time() * 1000)


__all__ = ["Database", "DatabaseBusy", "DatabaseError", "TaskExpired", "now_ms"]
