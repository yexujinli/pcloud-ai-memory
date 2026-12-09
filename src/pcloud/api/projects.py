"""CLOUD-01 M1 project API (`/x/v1`): independent client identity, versions,
persistent events, SSE push, cursor catch-up, content download and receipts."""
from __future__ import annotations

import asyncio
import json
import threading
import time
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool

from ..auth.service import TokenBucket

router = APIRouter(prefix='/x/v1', tags=['projects'])

HEARTBEAT_SECONDS = 15.0
SSE_POLL_SECONDS = 0.5
PROJECT_JSON_BODY_LIMIT = 64 * 1024
PROJECT_PUBLISH_BODY_LIMIT = 45 * 1024 * 1024


class _BodyTooLarge(Exception):
    pass


class _InvalidBody(Exception):
    def __init__(self, code: str = 'invalid_request', status: int = 422) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


class _RateLimited(Exception):
    def __init__(self, retry_after: int) -> None:
        super().__init__('rate_limited')
        self.retry_after = max(1, int(retry_after))


def _error(
    status: int,
    code: str,
    request: Request | None = None,
    *,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        {'error': {'code': code, 'retryable': status >= 500 or status == 429}},
        status_code=status,
        headers=headers,
    )


def _check_rate_limit(request: Request, name: str, *, capacity: int, per_minute: int) -> None:
    limiters = getattr(request.app.state, 'project_rate_limiters', None)
    if limiters is None:
        limiters = {}
        request.app.state.project_rate_limiters = limiters
    entry = limiters.get(name)
    if entry is None:
        entry = (TokenBucket(capacity, per_minute), threading.Lock())
        limiters[name] = entry
    bucket, lock = entry
    with lock:
        ok, retry = bucket.allow()
    if not ok:
        raise _RateLimited(retry)


def _service(request: Request):
    service = getattr(request.app.state, 'projects_service', None)
    if service is None:
        raise _ServiceUnavailable()
    return service


class _ServiceUnavailable(Exception):
    pass


def _bearer(request: Request) -> str:
    header = request.headers.get('authorization', '')
    if not header.lower().startswith('bearer '):
        return ''
    return header[7:].strip()


def _ctx(request: Request) -> dict[str, Any]:
    service = _service(request)
    token = _bearer(request)
    if not token:
        raise _AuthError()
    try:
        return service.authenticate(token)
    except Exception as exc:  # ProjectError(401) or a rejected token
        if getattr(exc, 'status', None) == 401:
            raise _AuthError() from None
        raise


class _AuthError(Exception):
    pass


def _check_project(ctx: dict, project_id: str) -> None:
    if ctx['project_id'] != project_id:
        raise _Forbidden()


class _Forbidden(Exception):
    pass


def _project_error(exc: Exception):
    status = getattr(exc, 'status', 500)
    code = getattr(exc, 'code', 'internal')
    return _error(status, code)


async def _read_json_limited(request: Request, limit: int = PROJECT_JSON_BODY_LIMIT) -> dict[str, Any]:
    length = request.headers.get('content-length')
    if length is not None:
        try:
            if int(length) > limit:
                raise _BodyTooLarge()
        except ValueError:
            raise _InvalidBody('content_length_invalid', 400) from None
    total = bytearray()
    async for block in request.stream():
        if len(total) + len(block) > limit:
            raise _BodyTooLarge()
        total.extend(block)
    try:
        body = json.loads(total.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise _InvalidBody('invalid_request', 422) from None
    if not isinstance(body, dict):
        raise _InvalidBody('invalid_request', 422)
    return body


@router.post('/auth/token')
async def issue_token(request: Request):
    try:
        _check_rate_limit(request, 'auth_token', capacity=5, per_minute=15)
        service = _service(request)
        body = await _read_json_limited(request, PROJECT_JSON_BODY_LIMIT)
        client_id = body.get('client_id')
        secret = body.get('client_secret')
        if not isinstance(client_id, str) or not isinstance(secret, str):
            return _error(422, 'invalid_request')
        value = await run_in_threadpool(service.issue_token, client_id, secret)
        return JSONResponse(value)
    except _RateLimited as exc:
        return _error(429, 'rate_limited', headers={'Retry-After': str(exc.retry_after)})
    except _BodyTooLarge:
        return _error(413, 'body_too_large')
    except _InvalidBody as exc:
        return _error(exc.status, exc.code)
    except Exception as exc:
        return _project_error(exc)


@router.get('/projects/{project_id}')
async def project_detail(project_id: str, request: Request):
    try:
        _check_rate_limit(request, 'general', capacity=40, per_minute=240)
        ctx = _ctx(request)
        _check_project(ctx, project_id)
        service = _service(request)
        value = await run_in_threadpool(service.project_public, project_id)
        value['scopes'] = sorted(ctx['scopes'])
        return JSONResponse(value)
    except _RateLimited as exc:
        return _error(429, 'rate_limited', headers={'Retry-After': str(exc.retry_after)})
    except _AuthError:
        return _error(401, 'unauthenticated')
    except _Forbidden:
        return _error(403, 'project_forbidden')
    except Exception as exc:
        return _project_error(exc)


@router.get('/projects/{project_id}/files')
async def list_files(project_id: str, request: Request):
    try:
        _check_rate_limit(request, 'general', capacity=40, per_minute=240)
        ctx = _ctx(request)
        _check_project(ctx, project_id)
        service = _service(request)
        return JSONResponse({'files': await run_in_threadpool(service.list_files, ctx)})
    except _RateLimited as exc:
        return _error(429, 'rate_limited', headers={'Retry-After': str(exc.retry_after)})
    except _AuthError:
        return _error(401, 'unauthenticated')
    except _Forbidden:
        return _error(403, 'project_forbidden')
    except Exception as exc:
        return _project_error(exc)


@router.post('/projects/{project_id}/files/versions')
async def publish_version(project_id: str, request: Request):
    import base64

    try:
        _check_rate_limit(request, 'publish', capacity=15, per_minute=60)
        ctx = _ctx(request)
        _check_project(ctx, project_id)
        service = _service(request)
        body = await _read_json_limited(request, PROJECT_PUBLISH_BODY_LIMIT)
        path = body.get('path')
        content_b64 = body.get('content_b64')
        if not isinstance(path, str) or not isinstance(content_b64, str):
            return _error(422, 'invalid_request')
        try:
            content = base64.b64decode(content_b64, validate=True)
        except Exception:
            return _error(422, 'invalid_content_encoding')
        result = await run_in_threadpool(
            service.publish, ctx, path, content,
            sha256=body.get('sha256') if isinstance(body.get('sha256'), str) else None,
            base_version=body.get('base_version') if isinstance(body.get('base_version'), int) else None,
            idempotency_key=body.get('idempotency_key') if isinstance(body.get('idempotency_key'), str) else None,
            media_type=body.get('media_type') if isinstance(body.get('media_type'), str) else None)
        return JSONResponse(result, status_code=201)
    except _RateLimited as exc:
        return _error(429, 'rate_limited', headers={'Retry-After': str(exc.retry_after)})
    except _BodyTooLarge:
        return _error(413, 'body_too_large')
    except _InvalidBody as exc:
        return _error(exc.status, exc.code)
    except _AuthError:
        return _error(401, 'unauthenticated')
    except _Forbidden:
        return _error(403, 'project_forbidden')
    except Exception as exc:
        return _project_error(exc)


@router.get('/projects/{project_id}/files/{file_id}/versions/{version_id}/content')
async def download_version(project_id: str, file_id: str, version_id: str, request: Request):
    try:
        _check_rate_limit(request, 'general', capacity=40, per_minute=240)
        ctx = _ctx(request)
        _check_project(ctx, project_id)
        service = _service(request)
        data, meta = await run_in_threadpool(service.read_content, ctx, file_id, version_id)
        return Response(content=data, media_type='application/octet-stream', headers={
            'X-Project-Sha256': meta['sha256'], 'X-Project-Size': str(meta['size']),
            'X-Project-Version': str(meta['version']), 'X-Project-Version-Id': meta['version_id'],
            'Cache-Control': 'no-store'})
    except _RateLimited as exc:
        return _error(429, 'rate_limited', headers={'Retry-After': str(exc.retry_after)})
    except _AuthError:
        return _error(401, 'unauthenticated')
    except _Forbidden:
        return _error(403, 'project_forbidden')
    except Exception as exc:
        return _project_error(exc)


@router.get('/projects/{project_id}/events')
async def list_events(project_id: str, request: Request, after: int = 0, limit: int = 50):
    try:
        _check_rate_limit(request, 'general', capacity=40, per_minute=240)
        ctx = _ctx(request)
        _check_project(ctx, project_id)
        if not 1 <= limit <= 200:
            return _error(422, 'invalid_limit')
        service = _service(request)
        value = await run_in_threadpool(service.events_after, ctx, after, limit)
        return JSONResponse(value)
    except _RateLimited as exc:
        return _error(429, 'rate_limited', headers={'Retry-After': str(exc.retry_after)})
    except _AuthError:
        return _error(401, 'unauthenticated')
    except _Forbidden:
        return _error(403, 'project_forbidden')
    except Exception as exc:
        return _project_error(exc)


@router.post('/receipts')
async def add_receipt(request: Request):
    try:
        _check_rate_limit(request, 'general', capacity=40, per_minute=240)
        ctx = _ctx(request)
        body = await _read_json_limited(request, PROJECT_JSON_BODY_LIMIT)
        event_id = body.get('event_id')
        status = body.get('status')
        if not isinstance(event_id, str) or not isinstance(status, str):
            return _error(422, 'invalid_request')
        service = _service(request)
        value = await run_in_threadpool(service.add_receipt, ctx, event_id, status,
                                        body.get('error_code') if isinstance(body.get('error_code'), str) else None)
        return JSONResponse(value, status_code=202)
    except _RateLimited as exc:
        return _error(429, 'rate_limited', headers={'Retry-After': str(exc.retry_after)})
    except _BodyTooLarge:
        return _error(413, 'body_too_large')
    except _InvalidBody as exc:
        return _error(exc.status, exc.code)
    except _AuthError:
        return _error(401, 'unauthenticated')
    except Exception as exc:
        return _project_error(exc)


@router.get('/projects/{project_id}/events/stream')
async def event_stream(project_id: str, request: Request, after: int = 0):
    try:
        _check_rate_limit(request, 'general', capacity=40, per_minute=240)
        ctx = _ctx(request)
        _check_project(ctx, project_id)
    except _RateLimited as exc:
        return _error(429, 'rate_limited', headers={'Retry-After': str(exc.retry_after)})
    except _AuthError:
        return _error(401, 'unauthenticated')
    except _Forbidden:
        return _error(403, 'project_forbidden')
    service = _service(request)
    token = _bearer(request)

    async def generator():
        cursor = after
        last_ping = time.monotonic()
        while True:
            if await request.is_disconnected():
                return
            try:
                live_ctx = await run_in_threadpool(service.authenticate, token)
                if live_ctx['project_id'] != project_id:
                    yield 'event: revoked\ndata: {"reason":"project_changed"}\n\n'
                    return
                value = await run_in_threadpool(service.events_after, live_ctx, cursor, 100)
            except Exception:
                yield 'event: revoked\ndata: {"reason":"credentials_invalid"}\n\n'
                return
            events = value.get('events') or []
            if events:
                for event in events:
                    payload = json.dumps(event, ensure_ascii=False, separators=(',', ':'))
                    yield 'id: %d\nevent: %s\ndata: %s\n\n' % (event['seq'], event['type'], payload)
                    cursor = event['seq']
                last_ping = time.monotonic()
            elif time.monotonic() - last_ping >= HEARTBEAT_SECONDS:
                yield ': ping\n\n'
                last_ping = time.monotonic()
            await asyncio.sleep(SSE_POLL_SECONDS)

    return StreamingResponse(generator(), media_type='text/event-stream', headers={
        'Cache-Control': 'no-store', 'Connection': 'keep-alive', 'X-Accel-Buffering': 'no'})

@router.delete('/projects/{project_id}/clients/{client_id}')
async def revoke_client(project_id: str, client_id: str, request: Request):
    try:
        _check_rate_limit(request, 'general', capacity=40, per_minute=240)
        ctx = _ctx(request)
        _check_project(ctx, project_id)
        service = _service(request)
        service.require(ctx, 'manage')
        target = service.db.query_one('SELECT project_id FROM project_clients WHERE id=?', (client_id,))
        if target is None or target['project_id'] != project_id:
            return _error(404, 'client_not_found')
        await run_in_threadpool(service.revoke_client, client_id)
        return JSONResponse({'revoked': client_id})
    except _RateLimited as exc:
        return _error(429, 'rate_limited', headers={'Retry-After': str(exc.retry_after)})
    except _AuthError:
        return _error(401, 'unauthenticated')
    except _Forbidden:
        return _error(403, 'project_forbidden')
    except Exception as exc:
        return _project_error(exc)