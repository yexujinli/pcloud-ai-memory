"""Capabilities, real session principals and deny-by-default dependencies.

The ordinary app builds ``app.state.auth_service`` during startup. ``get_principal``
reads only the Secure HttpOnly session cookie and never accepts a token from a
header, query string or request body. Test fixtures may override this dependency
in-process; there is no HTTP switch that enables a synthetic principal.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import StrEnum

from fastapi import Depends, Request
from starlette.concurrency import run_in_threadpool

from ..api.errors import forbidden, unauthenticated
from ..config import REAUTH_WINDOW_MS

SESSION_COOKIE = "__Host-pc_sess"
TUNNEL_SESSION_COOKIE = "pc_sess"
ADMIN_COOKIE = "__Host-pc_admin"


def session_cookie_name(cfg) -> str:
    if cfg is not None and not cfg.secure_cookie:
        return TUNNEL_SESSION_COOKIE
    return SESSION_COOKIE


class Capability(StrEnum):
    FILES_READ = "files.read"
    FILES_WRITE = "files.write"
    FILES_DELETE = "files.delete"
    ADMIN_READ = "admin.read"
    ADMIN_WRITE = "admin.write"
    AI_READ = "ai.read"
    AI_WRITE = "ai.write"


SESSION_CAPABILITIES = frozenset(
    {Capability.FILES_READ, Capability.FILES_WRITE, Capability.FILES_DELETE}
)
AI_CAPABILITIES = frozenset({Capability.AI_READ, Capability.AI_WRITE})
ADMIN_CAPABILITIES = frozenset({Capability.ADMIN_READ, Capability.ADMIN_WRITE})


def _now_ms() -> int:
    return int(time.time() * 1000)


@dataclass(frozen=True)
class Principal:
    kind: str  # "session" | "ai" | "admin"
    actor_id: str
    capabilities: frozenset[Capability]
    reauth_at_ms: int | None = None
    owner_id: str | None = None
    session_id: str | None = None

    @property
    def data_owner_id(self) -> str:
        """Stable human owner; session actor_id may rotate on re-login."""
        return self.owner_id or self.actor_id


async def get_principal(request: Request) -> Principal | None:
    auth = getattr(request.app.state, "auth_service", None)
    if auth is None:
        return None
    cookie_name = session_cookie_name(getattr(request.app.state, "cfg", None))
    token = request.cookies.get(cookie_name)
    if not token:
        return None
    session = await run_in_threadpool(auth.session_by_token, token)
    if session is None:
        return None
    reauth = await run_in_threadpool(auth.reauth_valid, session)
    caps = set(SESSION_CAPABILITIES)
    if reauth:
        caps.update(ADMIN_CAPABILITIES)
    return Principal(
        "session", session.id, frozenset(caps),
        reauth_at_ms=session.reauth_at_ms if reauth else None,
        owner_id=session.owner_id, session_id=session.id,
    )


def require_capability(capability: Capability):
    def dependency(principal: Principal | None = Depends(get_principal)) -> Principal:
        if principal is None:
            raise unauthenticated()
        if capability not in principal.capabilities:
            raise forbidden("insufficient_capability")
        return principal

    return dependency


def require_admin(capability: Capability = Capability.ADMIN_READ):
    def dependency(principal: Principal | None = Depends(get_principal)) -> Principal:
        if principal is None:
            raise unauthenticated()
        if capability not in principal.capabilities:
            raise forbidden("admin_only")
        if principal.reauth_at_ms is None:
            raise forbidden("reauth_required")
        delta = _now_ms() - principal.reauth_at_ms
        if delta < 0 or delta > REAUTH_WINDOW_MS:
            raise forbidden("reauth_required")
        return principal

    return dependency


__all__ = [
    "ADMIN_CAPABILITIES",
    "ADMIN_COOKIE",
    "AI_CAPABILITIES",
    "Capability",
    "Principal",
    "SESSION_CAPABILITIES",
    "SESSION_COOKIE",
    "TUNNEL_SESSION_COOKIE",
    "get_principal",
    "require_admin",
    "require_capability",
    "session_cookie_name",
]
