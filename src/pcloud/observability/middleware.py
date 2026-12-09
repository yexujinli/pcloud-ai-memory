"""Request guard: host whitelist, request id, structured access log."""

from __future__ import annotations

import re
import time
import uuid

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from ..api.errors import ERR_PREFIX
from ..hosts import classify_host, path_allowed
from .logging import get_logger

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def _request_id(request: Request) -> str:
    raw = request.headers.get("x-request-id", "")
    if _REQUEST_ID_RE.fullmatch(raw):
        return raw
    return uuid.uuid4().hex


def _log(kind: str, *, request_id: str, method: str, path: str, status: int, duration_ms: int) -> None:
    logger = get_logger(kind)
    logger.info(
        "http_request",
        extra={
            "request_id": request_id,
            "component": "http",
            "action": "http_request",
            "result": "ok" if status < 500 else "error",
            "error_code": None if status < 400 else f"http_{status}",
            "method": method,
            "path": path[:200],
            "status": status,
            "duration_ms": duration_ms,
        },
    )


class GuardMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        cfg = request.app.state.cfg
        started = time.perf_counter()
        request_id = _request_id(request)
        request.state.request_id = request_id

        host_class = classify_host(request.headers.get("host"), cfg)
        path = request.url.path
        poc_static = bool(getattr(request.app.state, "poc_static_enabled", False))
        allowed = path_allowed(host_class, path, cfg.ready_enabled, cfg.project_api_enabled) if host_class else False
        if poc_static and host_class == "files" and (path == "/poc" or path.startswith("/poc/")):
            allowed = True
        if host_class is None or not allowed:
            response = JSONResponse(
                {
                    "type": f"{ERR_PREFIX}not_found",
                    "status": 404,
                    "code": "not_found",
                    "request_id": request_id,
                },
                status_code=404,
            )
        else:
            request.state.host_class = host_class
            response = await call_next(request)

        duration_ms = int((time.perf_counter() - started) * 1000)
        _log(
            host_class or "ops",
            request_id=request_id,
            method=request.method,
            path=path,
            status=response.status_code,
            duration_ms=duration_ms,
        )
        response.headers["X-Request-Id"] = request_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; "
            "frame-src https://challenges.cloudflare.com; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self' https://challenges.cloudflare.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
        if host_class == "files" and (path.startswith("/auth/") or path.startswith("/admin") or path in {"/", "/login", "/files"}):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


__all__ = ["GuardMiddleware"]
