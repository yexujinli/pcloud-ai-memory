#!/usr/bin/env python3
"""Lightweight background SSE push receiver for CLOUD-01 (`/x/v1`).

Guarantees:
- Single-writer PID lock (`.writer.lock`) with stale-lock recovery.
- Persistent `cursor.json` and atomic `manifest.json` updates.
- SHA-256 verification before moving downloaded content into `files/<path>`.
- Staged receipts: `received` -> `downloaded` (or `failed`).
- Cursor catch-up before opening SSE, `410 cursor_expired` snapshot recovery,
  and exponential backoff reconnect on tunnel drops.
- Zero secrets in stdout, logs, manifest, or cursor files.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

# Allow running both as `python tools/cloud_memory/sse_sync.py` and `-m tools.cloud_memory.sse_sync`
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR.parent.parent) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR.parent.parent))

from tools.cloud_memory.auto_wakeup import AutoWakeupEngine  # noqa: E402
from tools.cloud_memory.client import (  # noqa: E402
    ClientConfig,
    CloudApiError,
    CloudMemoryClient,
    atomic_write_bytes,
    atomic_write_json,
    default_cache_dir,
    load_client_config,
    safe_cache_relpath,
)


def _now_ms() -> int:
    return int(time.time() * 1000)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name == "nt":
        try:
            proc = subprocess.run(
                ["tasklist", "/FI", f"PID eq {int(pid)}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            return f'"{int(pid)}"' in (proc.stdout or "")
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


class WriterLock:
    def __init__(self, lock_path: Path, label: str) -> None:
        self.lock_path = lock_path
        self.label = label
        self.acquired = False

    def acquire(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {"pid": os.getpid(), "label": self.label, "started_at_ms": _now_ms()},
            ensure_ascii=False,
        ).encode("utf-8")
        for attempt in range(2):
            try:
                fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                try:
                    os.write(fd, payload)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                self.acquired = True
                return
            except FileExistsError:
                stale = False
                existing_pid = None
                try:
                    data = json.loads(self.lock_path.read_text(encoding="utf-8"))
                    existing_pid = int(data.get("pid") or 0)
                    if not _pid_alive(existing_pid):
                        stale = True
                except Exception:
                    stale = True
                if stale and attempt == 0:
                    try:
                        self.lock_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                    continue
                raise RuntimeError(
                    f"another sse_sync writer is active (pid={existing_pid}, lock={self.lock_path})"
                )

    def release(self) -> None:
        if self.acquired:
            try:
                self.lock_path.unlink(missing_ok=True)
            except OSError:
                pass
            self.acquired = False


class SseSyncRunner:
    def __init__(self, cfg: ClientConfig, cache_dir: Path, *, quiet: bool = False) -> None:
        self.cfg = cfg
        self.cache_dir = cache_dir
        self.files_dir = cache_dir / "files"
        self.cursor_path = cache_dir / "cursor.json"
        self.manifest_path = cache_dir / "manifest.json"
        self.log_path = cache_dir / "sync.log"
        self.client = CloudMemoryClient(cfg)
        self.quiet = quiet
        self.stop_requested = False

        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.files_dir.mkdir(parents=True, exist_ok=True)
        self.cursor = self._load_cursor()
        self.manifest = self._load_manifest()
        self.wakeup = AutoWakeupEngine(cfg, cache_dir, log_fn=self._log)

    def _log(self, event: str, **fields: Any) -> None:
        entry = {"ts_ms": _now_ms(), "label": self.cfg.label, "event": event, **fields}
        line = json.dumps(entry, ensure_ascii=False)
        try:
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass
        if not self.quiet:
            print(line, flush=True)

    def _load_cursor(self) -> dict[str, Any]:
        if self.cursor_path.is_file():
            try:
                data = json.loads(self.cursor_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("project_id") == self.cfg.project_id:
                    return data
            except Exception:
                pass
        return {
            "project_id": self.cfg.project_id,
            "client_id": self.cfg.client_id,
            "label": self.cfg.label,
            "last_seq": 0,
            "state": "idle",
            "updated_at_ms": _now_ms(),
            "last_error": None,
        }

    def _save_cursor(self, *, state: str | None = None, last_error: str | None = None) -> None:
        if state is not None:
            self.cursor["state"] = state
        self.cursor["last_error"] = last_error
        self.cursor["updated_at_ms"] = _now_ms()
        atomic_write_json(self.cursor_path, self.cursor)

    def _load_manifest(self) -> dict[str, Any]:
        if self.manifest_path.is_file():
            try:
                data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("files"), dict):
                    return data
            except Exception:
                pass
        return {
            "project_id": self.cfg.project_id,
            "project_name": self.cfg.project_name,
            "label": self.cfg.label,
            "updated_at_ms": _now_ms(),
            "files": {},
        }

    def _save_manifest(self) -> None:
        self.manifest["updated_at_ms"] = _now_ms()
        atomic_write_json(self.manifest_path, self.manifest)

    def _cache_file_bytes(
        self,
        *,
        remote_path: str,
        file_id: str,
        version_id: str,
        version: int,
        expected_sha256: str | None,
        event_id: str | None,
        seq: int | None,
    ) -> dict[str, Any]:
        rel = safe_cache_relpath(remote_path)
        data, meta = self.client.download_version(
            file_id, version_id, expected_sha256=expected_sha256
        )
        dest = (self.files_dir / Path(*rel.parts)).resolve()
        files_root = self.files_dir.resolve()
        if not dest.is_relative_to(files_root):
            raise ValueError(f"cache path escape rejected: {remote_path!r}")
        atomic_write_bytes(dest, data)
        record = {
            "path": remote_path,
            "file_id": file_id,
            "version_id": meta["version_id"],
            "version": int(meta["version"] if meta["version"] is not None else version),
            "sha256": meta["sha256"],
            "size": meta["size"],
            "event_id": event_id,
            "seq": seq,
            "cached_relpath": f"files/{rel.as_posix()}",
            "synced_at_ms": _now_ms(),
        }
        self.manifest["files"][remote_path] = record
        self._save_manifest()
        return record

    def _safe_receipt(self, event_id: str, status: str, error_code: str | None = None) -> None:
        try:
            self.client.add_receipt(event_id, status, error_code=error_code)
        except CloudApiError as exc:
            self._log("receipt_error", event_id=event_id, status=status, code=exc.code)

    def handle_event(self, event: dict[str, Any], *, live: bool = False) -> None:
        seq = int(event["seq"])
        event_id = str(event["event_id"])
        event_type = str(event.get("type") or "")
        if seq <= int(self.cursor.get("last_seq") or 0):
            return

        self._safe_receipt(event_id, "received")
        synced_rec: dict[str, Any] | None = None
        try:
            if event_type == "file.published":
                rec = self._cache_file_bytes(
                    remote_path=str(event["path"]),
                    file_id=str(event["file_id"]),
                    version_id=str(event["version_id"]),
                    version=int(event["version"]),
                    expected_sha256=str(event.get("sha256") or "") or None,
                    event_id=event_id,
                    seq=seq,
                )
                synced_rec = rec
                self._safe_receipt(event_id, "downloaded")
                self._log(
                    "file_synced",
                    seq=seq,
                    path=rec["path"],
                    version=rec["version"],
                    size=rec["size"],
                    sha256=rec["sha256"][:16],
                )
            else:
                self._log("event_ignored", seq=seq, type=event_type)
            self.cursor["last_seq"] = seq
            self._save_cursor(state="synced", last_error=None)
        except Exception as exc:
            err_code = exc.code if isinstance(exc, CloudApiError) else type(exc).__name__
            self._safe_receipt(event_id, "failed", error_code=err_code[:64])
            self._save_cursor(state="error", last_error=f"{err_code}: {exc}"[:200])
            raise

        if live and synced_rec is not None:
            try:
                rel = safe_cache_relpath(synced_rec["path"])
                dest = (self.files_dir / Path(*rel.parts)).resolve()
                if dest.is_file() and synced_rec["path"].casefold().endswith((".md", ".txt", ".json")):
                    raw_bytes = dest.read_bytes()
                    self.wakeup.handle_live_file(
                        synced_rec["path"],
                        synced_rec,
                        raw_bytes,
                        async_dispatch=True,
                    )
            except Exception as exc:
                self._log("wakeup_eval_error", seq=seq, error=f"{type(exc).__name__}: {exc}"[:160])

    def recover_expired_cursor(self) -> int:
        """Rebuild full local cache snapshot when server returns 410 cursor_expired."""
        self._log("cursor_expired_recover_start", old_seq=self.cursor.get("last_seq"))
        remote_files = self.client.list_files()
        self.manifest["files"] = {}
        synced = 0
        for item in remote_files:
            self._cache_file_bytes(
                remote_path=str(item["path"]),
                file_id=str(item["file_id"]),
                version_id=str(item["current_version_id"]),
                version=int(item["current_version"]),
                expected_sha256=None,
                event_id=None,
                seq=None,
            )
            synced += 1
        # Advance cursor to current event tail without re-downloading.
        tail = 0
        while True:
            page = self.client.list_events(after=tail, limit=200)
            next_after = int(page.get("next_after") or tail)
            events = page.get("events") or []
            tail = max(tail, next_after)
            if len(events) < 200:
                break
        self.cursor["last_seq"] = tail
        self._save_cursor(state="recovered", last_error=None)
        self._log("cursor_expired_recover_done", files=synced, new_seq=tail)
        return synced

    def catch_up(self) -> int:
        processed = 0
        while not self.stop_requested:
            after = int(self.cursor.get("last_seq") or 0)
            try:
                page = self.client.list_events(after=after, limit=100)
            except CloudApiError as exc:
                if exc.status == 410 and exc.code == "cursor_expired":
                    self.recover_expired_cursor()
                    return processed
                raise
            events = page.get("events") or []
            if not events:
                self._save_cursor(state="caught_up", last_error=None)
                return processed
            for evt in events:
                self.handle_event(evt, live=False)
                processed += 1
            if len(events) < 100:
                self._save_cursor(state="caught_up", last_error=None)
                return processed
        return processed

    def run_once(self) -> dict[str, Any]:
        processed = self.catch_up()
        summary = {
            "mode": "once",
            "label": self.cfg.label,
            "project_id": self.cfg.project_id,
            "processed_events": processed,
            "last_seq": int(self.cursor.get("last_seq") or 0),
            "cached_files": len(self.manifest.get("files") or {}),
            "cache_dir": str(self.cache_dir),
        }
        self._log("once_complete", **summary)
        return summary

    def run_forever(
        self,
        *,
        max_events: int | None = None,
        max_seconds: float | None = None,
    ) -> int:
        backoff = 1.0
        live_events = 0
        started = time.monotonic()
        self._log("sse_start", project_id=self.cfg.project_id, last_seq=self.cursor.get("last_seq"))

        while not self.stop_requested:
            if max_seconds is not None and (time.monotonic() - started) >= max_seconds:
                self._log("sse_stop_max_seconds", live_events=live_events)
                return 0
            try:
                caught = self.catch_up()
                if caught:
                    live_events += caught
                    if max_events is not None and live_events >= max_events:
                        self._log("sse_stop_max_events", live_events=live_events)
                        return 0
                backoff = 1.0
                self._save_cursor(state="streaming", last_error=None)
                after = int(self.cursor.get("last_seq") or 0)
                read_timeout = 35.0
                if max_seconds is not None:
                    remaining = max(1.0, max_seconds - (time.monotonic() - started))
                    read_timeout = min(read_timeout, remaining)
                for frame in self.client.iter_sse_events(after=after, read_timeout=read_timeout):
                    if self.stop_requested:
                        return 0
                    ev_name = frame.get("event")
                    data = frame.get("data")
                    if ev_name == "revoked":
                        self._save_cursor(state="revoked", last_error="client_revoked")
                        self._log("sse_revoked", data=data)
                        return 3
                    if isinstance(data, dict) and "seq" in data and "event_id" in data:
                        self.handle_event(data, live=True)
                        live_events += 1
                        if max_events is not None and live_events >= max_events:
                            self._log("sse_stop_max_events", live_events=live_events)
                            return 0
                    if max_seconds is not None and (time.monotonic() - started) >= max_seconds:
                        self._log("sse_stop_max_seconds", live_events=live_events)
                        return 0
            except CloudApiError as exc:
                if exc.status == 401:
                    self._save_cursor(state="revoked", last_error=exc.code)
                    self._log("sse_auth_rejected", status=401, code=exc.code)
                    return 3
                if exc.status == 410 and exc.code == "cursor_expired":
                    self.recover_expired_cursor()
                    continue
                self._save_cursor(state="reconnecting", last_error=str(exc)[:200])
                self._log("sse_reconnect", error=str(exc)[:200], backoff_s=backoff)
            except TimeoutError:
                # Normal idle timeout when max_seconds is set or stream restarted.
                continue
            except Exception as exc:
                self._save_cursor(state="reconnecting", last_error=f"{type(exc).__name__}: {exc}"[:200])
                self._log("sse_error", error=f"{type(exc).__name__}: {exc}"[:200], backoff_s=backoff)

            if self.stop_requested:
                break
            if max_seconds is not None and (time.monotonic() - started) >= max_seconds:
                self._log("sse_stop_max_seconds", live_events=live_events)
                return 0
            time.sleep(backoff)
            backoff = min(backoff * 2.0, 30.0)
        self._save_cursor(state="stopped", last_error=None)
        return 0


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="CLOUD-01 background SSE push receiver")
    parser.add_argument(
        "--config",
        default=os.environ.get("PCLOUD_CLIENT_CONFIG", ""),
        help="Path to client config JSON (or set PCLOUD_CLIENT_CONFIG)",
    )
    parser.add_argument("--cache-dir", default="", help="Optional cache directory override")
    parser.add_argument("--once", action="store_true", help="Catch up once and exit")
    parser.add_argument("--max-events", type=int, default=None, help="Stop after N events (testing)")
    parser.add_argument("--max-seconds", type=float, default=None, help="Stop after S seconds (testing)")
    parser.add_argument("--quiet", action="store_true", help="Log only to sync.log")
    args = parser.parse_args(argv)

    if not args.config:
        parser.error("--config or PCLOUD_CLIENT_CONFIG is required")

    cfg = load_client_config(args.config)
    cache_dir = Path(args.cache_dir).expanduser().resolve() if args.cache_dir else default_cache_dir(cfg)
    lock = WriterLock(cache_dir / ".writer.lock", cfg.label)
    try:
        lock.acquire()
    except RuntimeError as exc:
        print(json.dumps({"error": "lock_busy", "detail": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2

    runner = SseSyncRunner(cfg, cache_dir, quiet=args.quiet)

    def _handle_stop(_signum: int, _frame: Any) -> None:
        runner.stop_requested = True

    signal.signal(signal.SIGINT, _handle_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_stop)

    try:
        if args.once:
            runner.run_once()
            return 0
        return runner.run_forever(max_events=args.max_events, max_seconds=args.max_seconds)
    finally:
        lock.release()


if __name__ == "__main__":
    sys.exit(main())
