"""Authentication, session and first-factor endpoints on the files host."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from starlette.concurrency import run_in_threadpool

from ..auth.principal import session_cookie_name
from ..auth.policy import WriteContext, require_write_context
from ..auth.service import AuthFailure, AuthService, LOGIN_BODY_LIMIT, SESSION_TTL_MS
from .errors import ApiError

router = APIRouter(tags=["auth"])


def _auth(request: Request) -> AuthService:
    auth = getattr(request.app.state, "auth_service", None)
    if auth is None:
        raise ApiError(503, "auth_unavailable")
    return auth


def _source(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _check_origin(request: Request) -> None:
    cfg = request.app.state.cfg
    origin = request.headers.get("origin")
    if not origin or origin != cfg.public_origin:
        raise ApiError(403, "origin_invalid")


async def read_json_limited(request: Request, limit: int = LOGIN_BODY_LIMIT) -> dict[str, Any]:
    length = request.headers.get("content-length")
    if length is not None:
        try:
            if int(length) > limit:
                raise ApiError(413, "body_too_large")
        except ValueError:
            raise ApiError(400, "content_length_invalid")
    total = bytearray()
    async for block in request.stream():
        if len(total) + len(block) > limit:
            raise ApiError(413, "body_too_large")
        total.extend(block)
    try:
        value = json.loads(total.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ApiError(422, "body_invalid")
    if not isinstance(value, dict):
        raise ApiError(422, "body_invalid")
    return value


def _translate(exc: AuthFailure) -> ApiError:
    headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
    return ApiError(exc.status, exc.code, headers=headers)


def _set_session_cookie(response: Response, token: str, max_age_s: int = SESSION_TTL_MS // 1000, *,
                        secure: bool = True, cookie_name: str = "__Host-pc_sess") -> None:
    response.set_cookie(
        cookie_name, token, max_age=max_age_s, path="/", secure=secure,
        httponly=True, samesite="strict",
    )
    response.headers["Cache-Control"] = "no-store"


def _clear_session_cookie(response: Response, *, secure: bool = True, cookie_name: str = "__Host-pc_sess") -> None:
    response.delete_cookie(cookie_name, path="/", secure=secure, httponly=True, samesite="strict")
    response.headers["Cache-Control"] = "no-store"


async def _session(request: Request):
    auth = _auth(request)
    cookie_name = session_cookie_name(getattr(request.app.state, "cfg", None))
    token = request.cookies.get(cookie_name)
    session = await run_in_threadpool(auth.session_by_token, token)
    if session is None:
        raise ApiError(401, "unauthenticated")
    return session


@router.get("/auth/status")
async def auth_status(request: Request) -> dict[str, Any]:
    auth = _auth(request)
    cfg = request.app.state.cfg
    initialized = await run_in_threadpool(auth.initialized)
    return {
        "initialized": initialized,
        "access_mode": cfg.access_mode,
        "turnstile_required": cfg.turnstile_required,
        "turnstile_configured": auth.verifier is not None,
        "turnstile_site_key": getattr(request.app.state, "turnstile_site_key", None),
        # Only a test assembly sets this; ordinary startup leaves it None.
        "turnstile_test_token": getattr(request.app.state, "turnstile_test_token", None),
        "auth_required": True,
    }


@router.get("/auth/challenge")
async def auth_challenge(request: Request) -> dict[str, Any]:
    auth = _auth(request)
    try:
        result = await run_in_threadpool(auth.create_challenge, _source(request))
    except AuthFailure as exc:
        raise _translate(exc)
    return result


@router.post("/auth/login")
async def auth_login(request: Request) -> Response:
    _check_origin(request)
    cfg = request.app.state.cfg
    auth = _auth(request)
    body = await read_json_limited(request)
    challenge_id = body.get("challenge_id")
    nonce = body.get("nonce")
    password = body.get("password")
    token = body.get("turnstile_token")
    if not cfg.turnstile_required and token is None:
        token = ""
    if not all(isinstance(v, str) for v in (challenge_id, nonce, password, token)):
        raise ApiError(422, "body_invalid")
    try:
        result = await run_in_threadpool(
            auth.login, password=password, challenge_id=challenge_id, nonce=nonce,
            turnstile_token=token, source=_source(request),
        )
    except AuthFailure as exc:
        raise _translate(exc)
    response = Response(
        json.dumps({
            "owner_id": result.session.owner_id,
            "session_id": result.session.id[:8],
            "csrf_token": result.csrf_token,
            "expires_at_ms": result.session.expires_at_ms,
        }),
        media_type="application/json",
    )
    _set_session_cookie(response, result.token, secure=cfg.secure_cookie, cookie_name=session_cookie_name(cfg))
    return response


@router.get("/auth/session")
async def auth_current(request: Request) -> Response:
    auth = _auth(request)
    session = await _session(request)
    csrf = await run_in_threadpool(auth.rotate_csrf, session)
    response = Response(
        json.dumps({
            "owner_id": session.owner_id,
            "session_id": session.id[:8],
            "csrf_token": csrf,
            "expires_at_ms": session.expires_at_ms,
            "reauth": bool(session.reauth_at_ms),
        }),
        media_type="application/json",
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/auth/logout")
async def auth_logout(request: Request, ctx: WriteContext = Depends(require_write_context)) -> Response:
    auth = _auth(request)
    cfg = request.app.state.cfg
    await run_in_threadpool(auth.revoke_session, ctx.principal.session_id)
    response = Response(json.dumps({"ok": True}), media_type="application/json")
    _clear_session_cookie(response, secure=cfg.secure_cookie, cookie_name=session_cookie_name(cfg))
    return response


@router.post("/auth/logout-all")
async def auth_logout_all(request: Request, ctx: WriteContext = Depends(require_write_context)) -> Response:
    auth = _auth(request)
    cfg = request.app.state.cfg
    await run_in_threadpool(auth.revoke_all, ctx.principal.data_owner_id)
    response = Response(json.dumps({"ok": True}), media_type="application/json")
    _clear_session_cookie(response, secure=cfg.secure_cookie, cookie_name=session_cookie_name(cfg))
    return response


@router.post("/auth/password")
async def auth_password(request: Request, ctx: WriteContext = Depends(require_write_context)) -> Response:
    _check_origin(request)
    auth = _auth(request)
    cfg = request.app.state.cfg
    body = await read_json_limited(request)
    current = body.get("current_password")
    new = body.get("new_password")
    if not isinstance(current, str) or not isinstance(new, str):
        raise ApiError(422, "body_invalid")
    session = await run_in_threadpool(auth.session_by_id, ctx.principal.session_id)
    if session is None:
        raise ApiError(401, "unauthenticated")
    try:
        await run_in_threadpool(auth.change_password, session, current, new, source=_source(request))
    except AuthFailure as exc:
        raise _translate(exc)
    response = Response(json.dumps({"ok": True, "reauthenticate": True}), media_type="application/json")
    _clear_session_cookie(response, secure=cfg.secure_cookie, cookie_name=session_cookie_name(cfg))
    return response


__all__ = ["read_json_limited", "router"]
