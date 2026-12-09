"""Minimal protected management API (session + 5-minute password re-auth)."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from starlette.concurrency import run_in_threadpool

from ..auth.principal import Capability, require_admin, session_cookie_name
from ..auth.policy import WriteContext, require_write_context
from ..auth.service import AuthFailure, AuthService
from .auth import _check_origin, _clear_session_cookie, _translate, read_json_limited
from .errors import ApiError, not_implemented

router = APIRouter(prefix="/admin/api", tags=["admin"])


def _auth(request: Request) -> AuthService:
    auth = getattr(request.app.state, "auth_service", None)
    if auth is None:
        raise ApiError(503, "auth_unavailable")
    return auth


@router.post("/reauth")
async def reauth(request: Request, ctx: WriteContext = Depends(require_write_context)) -> dict[str, Any]:
    _check_origin(request)
    auth = _auth(request)
    body = await read_json_limited(request)
    password = body.get("password")
    if not isinstance(password, str):
        raise ApiError(422, "body_invalid")
    session = await run_in_threadpool(auth.session_by_id, ctx.principal.session_id)
    if session is None:
        raise ApiError(401, "unauthenticated")
    try:
        until = await run_in_threadpool(auth.reauthenticate, session, password, source=(request.client.host if request.client else "unknown"))
    except AuthFailure as exc:
        raise _translate(exc)
    return {"ok": True, "reauth_at_ms": until, "expires_in_ms": 300_000}


@router.post("/reauth/end")
async def end_reauth(request: Request, ctx: WriteContext = Depends(require_write_context)) -> dict[str, Any]:
    auth = _auth(request)
    session = await run_in_threadpool(auth.session_by_id, ctx.principal.session_id)
    if session is None:
        raise ApiError(401, "unauthenticated")
    await run_in_threadpool(auth.clear_reauth, session)
    return {"ok": True}


@router.get("/status", dependencies=[Depends(require_admin(Capability.ADMIN_READ))])
async def status(request: Request, principal=Depends(require_admin(Capability.ADMIN_READ))) -> dict[str, Any]:
    auth = _auth(request)
    sessions = await run_in_threadpool(auth.active_sessions, principal.data_owner_id)
    for item in sessions:
        item["current"] = item["session"] == (principal.session_id or "")[:8]
    return {
        "owner_id": principal.data_owner_id,
        "session_id": (principal.session_id or "")[:8],
        "reauth": True,
        "sessions": sessions,
        "initialized": True,
    }


@router.get("/sessions", dependencies=[Depends(require_admin(Capability.ADMIN_READ))])
async def sessions(request: Request, principal=Depends(require_admin(Capability.ADMIN_READ))) -> dict[str, Any]:
    auth = _auth(request)
    return {"sessions": await run_in_threadpool(auth.active_sessions, principal.data_owner_id)}


@router.post("/logout-all", dependencies=[Depends(require_admin(Capability.ADMIN_WRITE))])
async def logout_all(request: Request, principal=Depends(require_admin(Capability.ADMIN_WRITE)),
                     _ctx: WriteContext = Depends(require_write_context)) -> Response:
    auth = _auth(request)
    await run_in_threadpool(auth.revoke_all, principal.data_owner_id)
    response = Response(json.dumps({"ok": True}), media_type="application/json")
    cfg = request.app.state.cfg
    _clear_session_cookie(response, secure=cfg.secure_cookie, cookie_name=session_cookie_name(cfg))
    return response


@router.post("/password", dependencies=[Depends(require_admin(Capability.ADMIN_WRITE))])
async def change_password(request: Request, principal=Depends(require_admin(Capability.ADMIN_WRITE)),
                           _ctx: WriteContext = Depends(require_write_context)) -> Response:
    _check_origin(request)
    auth = _auth(request)
    body = await read_json_limited(request)
    new_password = body.get("new_password")
    if not isinstance(new_password, str):
        raise ApiError(422, "body_invalid")
    session = await run_in_threadpool(auth.session_by_id, principal.session_id)
    if session is None:
        raise ApiError(401, "unauthenticated")
    try:
        await run_in_threadpool(auth.change_password_via_reauth, session, new_password, source=(request.client.host if request.client else "unknown"))
    except AuthFailure as exc:
        raise _translate(exc)
    response = Response(json.dumps({"ok": True, "reauthenticate": True}), media_type="application/json")
    cfg = request.app.state.cfg
    _clear_session_cookie(response, secure=cfg.secure_cookie, cookie_name=session_cookie_name(cfg))
    return response


@router.post("/keys/rotate", dependencies=[Depends(require_admin(Capability.ADMIN_WRITE))])
def rotate_keys(_ctx: WriteContext = Depends(require_write_context)) -> None:
    raise not_implemented()


@router.post("/conflicts/{conflict_id}/resolve", dependencies=[Depends(require_admin(Capability.ADMIN_WRITE))])
def resolve_conflict(conflict_id: str, _ctx: WriteContext = Depends(require_write_context)) -> None:
    raise not_implemented()


@router.post("/items/{item_id}/restore", dependencies=[Depends(require_admin(Capability.ADMIN_WRITE))])
def restore_item(item_id: str, _ctx: WriteContext = Depends(require_write_context)) -> None:
    raise not_implemented()


__all__ = ["router"]
