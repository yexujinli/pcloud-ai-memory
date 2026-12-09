"""Files-host `/f/api` protocol endpoints (DEV-03)."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool

from ..auth.principal import Capability, Principal, get_principal, require_capability
from ..auth.policy import WriteContext, require_write_context
from ..files.service import ProtocolError, parse_range_header
from ..files.stream import StreamResources, iter_store_range
from ..files.zipstream import ZipStreamer
from .errors import ApiError, forbidden, not_found

router = APIRouter(prefix="/f/api", tags=["files"])
MAX_JSON_BODY = 64 * 1024
logger = logging.getLogger(__name__)


class ManagedStreamingResponse(StreamingResponse):
    """Release the plan's resources even when ASGI response start fails.

    Starlette background tasks are not a reliable cleanup hook for an exception
    raised by ``send`` before the body iterator starts. This wrapper owns the
    plan resources for the entire ASGI call and releases exactly once on normal
    completion, cancellation, or send failure.
    """

    def __init__(self, *args, resources: StreamResources, **kwargs) -> None:
        self._resources = resources
        self.cleanup_error_type: str | None = None
        super().__init__(*args, **kwargs)

    async def __call__(self, scope, receive, send):
        async def cleanup():
            try:
                # Closing the body generator is what makes _async_chunks close
                # its inner producer, join it, or transfer ownership to the
                # retained watchdog. Do this before releasing plan resources.
                await self.body_iterator.aclose()
            except BaseException as exc:
                # Original send/cancel error remains the externally visible one;
                # resource ownership still falls through to retain/settle/release.
                self.cleanup_error_type = type(exc).__name__
                self._resources.record_cleanup_error(exc, "body_close")
                logger.warning("stream body close failed: %s", type(exc).__name__)
            finally:
                if self.cleanup_error_type is None:
                    await run_in_threadpool(self._resources.release)
                else:
                    # A failed close is not proof that the producer stopped.
                    # Retain first, then release only after its completion event.
                    await run_in_threadpool(self._resources.retain)
                    await run_in_threadpool(self._resources.settle_retained)

        async def cleanup_after_exit():
            cleanup_task = asyncio.create_task(cleanup())
            try:
                await asyncio.shield(cleanup_task)
            except asyncio.CancelledError:
                # Do not release before the shielded close/join finishes. Wait
                # for cleanup, then let the original cancellation propagate.
                while not cleanup_task.done():
                    try:
                        await asyncio.shield(cleanup_task)
                    except asyncio.CancelledError:
                        continue
                raise

        try:
            await send({
                "type": "http.response.start",
                "status": self.status_code,
                "headers": self.raw_headers,
            })
            async for chunk in self.body_iterator:
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            await cleanup_after_exit()


def _service(request: Request):
    service = getattr(request.app.state, "files_service", None)
    if service is None:
        raise ApiError(503, "files_unavailable")
    return service


def _translate(exc: ProtocolError):
    raise ApiError(exc.status, exc.code, headers=exc.headers)


def _request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "req-local")


def _idem_key(request: Request) -> str:
    key = request.headers.get("idempotency-key")
    if not key:
        raise ApiError(400, "idempotency_key_required")
    return key


async def _json_body(request: Request) -> dict[str, Any]:
    length = request.headers.get("content-length")
    if length is not None:
        try:
            if int(length) > MAX_JSON_BODY:
                raise ApiError(413, "body_too_large")
        except ValueError:
            raise ApiError(400, "content_length_invalid")
    total = bytearray()
    async for block in request.stream():
        if len(total) + len(block) > MAX_JSON_BODY:
            raise ApiError(413, "body_too_large")
        total.extend(block)
    try:
        value = json.loads(total.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ApiError(422, "body_invalid")
    if not isinstance(value, dict):
        raise ApiError(422, "body_invalid")
    return value


def _read_principal(principal: Principal = Depends(require_capability(Capability.FILES_READ))) -> Principal:
    return principal


def _require_owner_session(principal: Principal) -> Principal:
    if principal.kind != "session":
        raise forbidden("session_only")
    return principal


def _file_headers(plan, *, body: bool) -> dict[str, str]:
    fallback = "".join(ch if 32 <= ord(ch) < 127 and ch not in '"\\' else "_" for ch in plan.name)[:120]
    disposition = f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(plan.name)}"
    headers = {
        "Content-Type": "application/octet-stream",
        "Content-Length": str(plan.length),
        "Content-Disposition": disposition,
        "Accept-Ranges": "bytes",
        "ETag": plan.etag,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store",
    }
    if plan.status == 206:
        headers["Content-Range"] = f"bytes {plan.start}-{plan.end}/{plan.size}"
    return headers


@router.post("/uploads")
async def create_upload(request: Request, ctx: WriteContext = Depends(require_write_context)):
    _require_owner_session(ctx.principal)
    key = _idem_key(request)
    body = await _json_body(request)
    try:
        result = await run_in_threadpool(
            _service(request).create_upload, ctx.principal, body, key, _request_id(request), ctx.epoch
        )
    except ProtocolError as exc:
        _translate(exc)
    return JSONResponse(result, status_code=201)


@router.get("/uploads/{upload_id}")
def get_upload(upload_id: str, request: Request,
               principal: Principal = Depends(require_capability(Capability.FILES_READ))):
    try:
        return _service(request).get_upload(principal, upload_id)
    except ProtocolError as exc:
        _translate(exc)


async def _read_limited(request: Request, limit: int) -> tuple[bytes | None, bool]:
    total = bytearray()
    async for block in request.stream():
        if len(total) + len(block) > limit:
            return None, True
        total.extend(block)
    return bytes(total), False


@router.put("/uploads/{upload_id}/chunks/{n}")
async def put_chunk(n: int, request: Request, upload_id: str,
                    ctx: WriteContext = Depends(require_write_context)):
    service = _service(request)
    _require_owner_session(ctx.principal)
    principal = ctx.principal
    sha = request.headers.get("x-chunk-sha256") or ""
    service.acquire_receive_slot()
    try:
        try:
            token = await run_in_threadpool(
                service.begin_chunk, principal, upload_id, n, sha256_header=sha, request_id=_request_id(request)
            )
        except ProtocolError as exc:
            _translate(exc)
        length = int(token["length"])
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) != length:
                    await run_in_threadpool(service.abort_chunk, token)
                    raise ApiError(422, "chunk_length_mismatch")
            except ValueError:
                await run_in_threadpool(service.abort_chunk, token)
                raise ApiError(400, "content_length_invalid")
        data = None
        too_long = False
        try:
            remaining = max(0.1, (int(token["deadline_ms"]) - int(time.time() * 1000)) / 1000)
            data, too_long = await asyncio.wait_for(_read_limited(request, length), timeout=remaining)
        except asyncio.TimeoutError:
            await run_in_threadpool(service.abort_chunk, token)
            raise ApiError(410, "chunk_lease_expired")
        except BaseException:
            await run_in_threadpool(service.abort_chunk, token)
            raise
        if too_long:
            await run_in_threadpool(service.abort_chunk, token)
            raise ApiError(422, "chunk_length_mismatch")
        try:
            await run_in_threadpool(service.finish_chunk, token, data or b"", request_id=_request_id(request))
        except ProtocolError as exc:
            _translate(exc)
        return Response(status_code=204)
    finally:
        service.release_receive_slot()


@router.post("/uploads/{upload_id}/complete")
async def complete_upload(upload_id: str, request: Request, ctx: WriteContext = Depends(require_write_context)):
    _require_owner_session(ctx.principal)
    key = _idem_key(request)
    try:
        result = await run_in_threadpool(
            _service(request).complete_upload, ctx.principal, upload_id, key,
            _request_id(request), ctx.epoch,
        )
    except ProtocolError as exc:
        _translate(exc)
    return JSONResponse(result, status_code=202)


@router.delete("/uploads/{upload_id}")
async def cancel_upload(upload_id: str, request: Request, ctx: WriteContext = Depends(require_write_context)):
    _require_owner_session(ctx.principal)
    key = _idem_key(request)
    try:
        result = await run_in_threadpool(
            _service(request).cancel_upload, ctx.principal, upload_id, key, _request_id(request)
        )
    except ProtocolError as exc:
        _translate(exc)
    return JSONResponse(result, status_code=202)


@router.get("/jobs/{job_id}")
def get_job(job_id: str, request: Request,
            principal: Principal = Depends(require_capability(Capability.FILES_READ))):
    try:
        return _service(request).get_job(principal, job_id)
    except ProtocolError as exc:
        _translate(exc)


@router.get("/files")
def list_files(request: Request, limit: int | None = None, cursor: str | None = None,
               principal: Principal = Depends(require_capability(Capability.FILES_READ))):
    try:
        return _service(request).list_files(principal, limit, cursor)
    except ProtocolError as exc:
        _translate(exc)


@router.get("/quota")
def get_quota(request: Request,
              principal: Principal = Depends(require_capability(Capability.FILES_READ))):
    try:
        return _service(request).quota_status(principal)
    except ProtocolError as exc:
        _translate(exc)


@router.get("/files/{file_id}")
def get_file(file_id: str, request: Request,
             principal: Principal = Depends(require_capability(Capability.FILES_READ))):
    try:
        return _service(request).get_file(principal, file_id)
    except ProtocolError as exc:
        _translate(exc)


@router.patch("/files/{file_id}")
async def patch_file(file_id: str, request: Request, ctx: WriteContext = Depends(require_write_context)):
    _require_owner_session(ctx.principal)
    key = _idem_key(request)
    body = await _json_body(request)
    try:
        result = await run_in_threadpool(
            _service(request).patch_file, ctx.principal, file_id, body, key, _request_id(request)
        )
    except ProtocolError as exc:
        _translate(exc)
    return JSONResponse(result, status_code=200)


@router.delete("/files/{file_id}")
async def delete_file(file_id: str, request: Request, ctx: WriteContext = Depends(require_write_context)):
    _require_owner_session(ctx.principal)
    key = _idem_key(request)
    try:
        result = await run_in_threadpool(
            _service(request).delete_file, ctx.principal, file_id, key, _request_id(request)
        )
    except ProtocolError as exc:
        _translate(exc)
    return JSONResponse(result, status_code=202)


def _download_plan(request: Request, file_id: str, principal: Principal):
    service = _service(request)
    try:
        plan = service.plan_download(
            principal, file_id, request.headers.get("range"), request.headers.get("if-range"),
        )
    except ProtocolError as exc:
        _translate(exc)
    return service, plan


_END = object()


def _deferred_close(iterator, pending: threading.Event, resources: StreamResources | None) -> None:
    """Close a sync iterator only after its in-flight thread-pool read exits.

    ``run_in_threadpool(next, ...)`` can be cancelled while the worker thread is
    still executing ``next``. Closing the generator then raises
    ``generator already executing`` and would release its lease while the
    producer is still alive. This closer waits for the exact read to finish,
    then closes, and only settles retained resources after producer completion.
    """

    def close_when_safe() -> None:
        pending.wait()
        try:
            close = getattr(iterator, "close", None)
            if close is not None:
                close()
        except BaseException as exc:  # noqa: BLE001 - recorded, never silently released
            if resources is not None:
                resources.record_cleanup_error(exc, "deferred_close")
        finally:
            if resources is not None:
                resources.settle_retained()

    threading.Thread(target=close_when_safe, name="pcloud-deferred-close", daemon=True).start()


async def _async_chunks(request: Request, iterator, guard=None, resources=None):
    stop = threading.Event()
    disconnected = asyncio.Event()
    last_check = 0.0
    bytes_since_check = 0
    first = True
    read_lock = threading.Lock()
    active_read: list[threading.Event | None] = [None]

    async def watch_disconnect():
        while not stop.is_set():
            try:
                if await request.is_disconnected():
                    disconnected.set()
                    if resources is not None:
                        # Cooperative stop only. Do not call iterator.close()
                        # here: a next() may still be executing in a worker.
                        resources.cancel()
                    return
            except Exception as exc:  # noqa: BLE001 - diagnostic only
                if resources is not None:
                    resources.record_cleanup_error(exc, "disconnect_probe")
                return
            await asyncio.sleep(0.25)

    watcher = asyncio.create_task(watch_disconnect())
    try:
        while True:
            if disconnected.is_set() or await request.is_disconnected():
                break
            if guard is not None and (first or bytes_since_check >= 1024 * 1024 or time.monotonic() - last_check >= 0.5):
                allowed = await run_in_threadpool(guard)
                last_check = time.monotonic()
                bytes_since_check = 0
                first = False
                if not allowed:
                    break
            pending = threading.Event()

            def call_next(pending_event: threading.Event = pending) -> object:
                try:
                    return next(iterator, _END)
                finally:
                    pending_event.set()

            def on_read_done(task, pending_event: threading.Event = pending) -> None:
                # Bind this read's event explicitly. The enclosing loop reuses
                # the name ``pending``; a late done callback must never signal
                # the next read's event.
                if task.cancelled():
                    # A cancelled read task does not prove that a worker which
                    # already entered next() has stopped. Leave the event
                    # unset so cleanup retains instead of closing concurrently.
                    if resources is not None:
                        resources.record_cleanup_error(
                            asyncio.CancelledError("read task cancelled"), "read_task"
                        )
                    return
                exc = task.exception()
                if exc is not None and not isinstance(
                    exc, (asyncio.CancelledError, StopAsyncIteration, BrokenPipeError)
                ):
                    if resources is not None:
                        resources.record_cleanup_error(exc, "read_task")
                # A threadpool setup failure can finish the task without ever
                # entering call_next; always release the deferred closer.
                pending_event.set()

            with read_lock:
                active_read[0] = pending
            # Shield the read task so task cancellation stops waiting for the
            # result but does not cancel the queued worker. If cancellation
            # lands before the worker starts, the task still runs call_next
            # and sets pending, so the deferred closer can never wait forever.
            read_task = asyncio.create_task(run_in_threadpool(call_next))
            read_task.add_done_callback(on_read_done)
            try:
                item = await asyncio.shield(read_task)
            finally:
                # If the await was cancelled, the worker may still be inside
                # next(); keep active_read set so cleanup can defer the close.
                if read_task.done() and pending.is_set():
                    with read_lock:
                        if active_read[0] is pending:
                            active_read[0] = None
            if item is _END:
                break
            bytes_since_check += len(item)
            yield item
    finally:
        stop.set()
        watcher.cancel()
        with read_lock:
            pending = active_read[0]
        in_flight = pending is not None and not pending.is_set()
        if in_flight:
            # Ownership transfers to the retained table before this coroutine
            # returns; the outer response's unconditional release becomes a
            # no-op until the deferred closer sees the producer exit.
            if resources is not None:
                resources.cancel()
                resources.retain()
            _deferred_close(iterator, pending, resources)
        else:
            close_error = None
            close = getattr(iterator, "close", None)
            if close is not None:
                try:
                    await run_in_threadpool(close)
                except BaseException as exc:
                    close_error = exc
                    if resources is not None:
                        resources.record_cleanup_error(exc, "body_close")
            if resources is not None:
                if close_error is None:
                    if resources.producer_started and not resources.producer_done:
                        # Even a successful close is not enough evidence when a
                        # tracked producer has not signalled completion.
                        await run_in_threadpool(resources.retain)
                        await run_in_threadpool(resources.settle_retained)
                    else:
                        await run_in_threadpool(resources.release)
                else:
                    # A close failure is not evidence that the producer stopped.
                    await run_in_threadpool(resources.retain)
                    await run_in_threadpool(resources.settle_retained)


def _stream_guard(request: Request, principal: Principal):
    security = getattr(request.app.state, "write_security", None)
    if security is None:
        return None
    try:
        epoch = security.authorization_epoch(principal)
    except Exception:  # noqa: BLE001 - closed/stale fixture must deny
        return lambda: False
    owner = principal.data_owner_id
    return lambda: bool(security.is_authorized(owner, epoch))


def _download_chunks(service, plan, resources):
    yield from iter_store_range(
        service.store, plan.lease_id, plan.start, plan.length,
        resources=resources,
    )


@router.get("/files/{file_id}/download")
async def download_file(file_id: str, request: Request,
                        principal: Principal = Depends(require_capability(Capability.FILES_READ))):
    service, plan = await run_in_threadpool(_download_plan, request, file_id, principal)
    headers = _file_headers(plan, body=True)
    resources = StreamResources(lambda: service.release_download(plan),
                                info={"kind": "download", "lease": plan.lease_id})
    if plan.size == 0:
        resources.release()
        return Response(status_code=plan.status, headers=headers)
    guard = _stream_guard(request, principal)
    try:
        if guard is not None and not await run_in_threadpool(guard):
            resources.release()
            raise forbidden("authorization_revoked")
        return ManagedStreamingResponse(
            _async_chunks(request, _download_chunks(service, plan, resources), guard, resources),
            status_code=plan.status, headers=headers, resources=resources,
        )
    except BaseException:
        resources.release()
        raise


@router.head("/files/{file_id}/download")
def head_file(file_id: str, request: Request,
              principal: Principal = Depends(require_capability(Capability.FILES_READ))):
    service, plan = _download_plan(request, file_id, principal)
    headers = _file_headers(plan, body=False)
    service.release_download(plan)
    return Response(status_code=plan.status, headers=headers)


@router.post("/zip/ticket")
async def zip_ticket(request: Request, ctx: WriteContext = Depends(require_write_context)):
    _require_owner_session(ctx.principal)
    body = await _json_body(request)
    ids = body.get("ids")
    if not isinstance(ids, list) or not 1 <= len(ids) <= 100 or not all(isinstance(i, str) for i in ids):
        raise ApiError(422, "body_invalid")
    store = getattr(request.app.state, "zip_tickets", None)
    if store is None:
        raise ApiError(503, "zip_unavailable")
    token = store.create(ctx.principal.data_owner_id, ctx.principal.session_id or "", ctx.epoch, ids)
    response = JSONResponse({"ticket": token, "expires_in_ms": 60_000})
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/zip/download")
async def zip_ticket_download(request: Request, ticket: str,
                              principal: Principal = Depends(require_capability(Capability.FILES_READ))):
    _require_owner_session(principal)
    store = getattr(request.app.state, "zip_tickets", None)
    if store is None:
        raise ApiError(503, "zip_unavailable")
    security = getattr(request.app.state, "write_security", None)
    epoch = security.authorization_epoch(principal) if security is not None else 0
    if security is None or not security.is_authorized(principal.data_owner_id, epoch):
        raise ApiError(403, "authorization_revoked")
    ids = store.consume(ticket, principal.data_owner_id, principal.session_id or "", epoch)
    if ids is None:
        raise ApiError(404, "zip_ticket_invalid")
    service = _service(request)
    try:
        plan = await run_in_threadpool(service.plan_zip, principal, list(ids))
    except ProtocolError as exc:
        _translate(exc)
    resources = StreamResources(lambda: service.release_zip(plan), info={"kind": "zip"})
    guard = _stream_guard(request, principal)
    try:
        if guard is not None and not await run_in_threadpool(guard):
            resources.release()
            raise forbidden("authorization_revoked")
        streamer = ZipStreamer(service, plan, resources=resources)
        headers = {
            "Content-Type": "application/zip",
            "Content-Disposition": 'attachment; filename="files.zip"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
            "Referrer-Policy": "no-referrer",
        }
        return ManagedStreamingResponse(_async_chunks(request, streamer.iter_chunks(), guard, resources),
                                 status_code=200, headers=headers, resources=resources)
    except BaseException:
        resources.release()
        raise


@router.post("/files/zip")
async def zip_files(request: Request, ctx: WriteContext = Depends(require_write_context)):
    _require_owner_session(ctx.principal)
    body = await _json_body(request)
    ids = body.get("ids")
    service = _service(request)
    try:
        plan = await run_in_threadpool(service.plan_zip, ctx.principal, ids)
    except ProtocolError as exc:
        _translate(exc)
    resources = StreamResources(lambda: service.release_zip(plan), info={"kind": "zip"})
    guard = _stream_guard(request, ctx.principal)
    try:
        if guard is not None and not await run_in_threadpool(guard):
            resources.release()
            raise forbidden("authorization_revoked")
        streamer = ZipStreamer(service, plan, resources=resources)
        headers = {
            "Content-Type": "application/zip",
            "Content-Disposition": 'attachment; filename="files.zip"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        }
        return ManagedStreamingResponse(_async_chunks(request, streamer.iter_chunks(), guard, resources),
                                 status_code=200, headers=headers, resources=resources)
    except BaseException:
        resources.release()
        raise


@router.post("/files/zip/form")
async def zip_files_form(request: Request,
                         principal: Principal = Depends(require_capability(Capability.FILES_READ))):
    """Native form POST so the browser can save the ZIP without a whole-file Blob."""
    _require_owner_session(principal)
    length = request.headers.get("content-length")
    if length is None:
        raise ApiError(411, "content_length_required")
    try:
        size = int(length)
    except ValueError:
        raise ApiError(400, "content_length_invalid")
    if size > 16 * 1024:
        raise ApiError(413, "body_too_large")
    form = await request.form()
    csrf = form.get("csrf_token")
    ids = form.getlist("ids")[:100]
    if not isinstance(csrf, str) or not ids:
        raise ApiError(422, "body_invalid")
    security = getattr(request.app.state, "write_security", None)
    if security is None or not security.validate(principal, request.headers.get("origin"), csrf):
        raise forbidden("csrf_invalid")
    service = _service(request)
    try:
        plan = await run_in_threadpool(service.plan_zip, principal, ids)
    except ProtocolError as exc:
        _translate(exc)
    resources = StreamResources(lambda: service.release_zip(plan), info={"kind": "zip"})
    guard = _stream_guard(request, principal)
    try:
        if guard is not None and not await run_in_threadpool(guard):
            resources.release()
            raise forbidden("authorization_revoked")
        streamer = ZipStreamer(service, plan, resources=resources)
        headers = {
            "Content-Type": "application/zip",
            "Content-Disposition": 'attachment; filename="files.zip"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        }
        return ManagedStreamingResponse(_async_chunks(request, streamer.iter_chunks(), guard, resources),
                                 status_code=200, headers=headers, resources=resources)
    except BaseException:
        resources.release()
        raise

__all__ = ["router"]
