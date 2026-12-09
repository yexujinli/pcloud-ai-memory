"""Write-path security: exact Origin, session-bound CSRF and re-checkable authorization.

No credential is created here. The ordinary app leaves ``write_security`` unset,
so an authenticated synthetic principal still cannot perform a write. Tests
install a StaticWriteSecurity in-process; it is never reachable through an HTTP
header/query/env switch.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fastapi import Depends, Request

from ..api.errors import forbidden, unauthenticated
from ..config import Config
from .principal import Capability, Principal, require_capability
from .service import AuthService


@dataclass(frozen=True)
class WriteContext:
    principal: Principal
    origin: str
    csrf_token: str
    epoch: int


class WriteSecurity(Protocol):
    def validate(self, principal: Principal, origin: str | None, token: str | None) -> bool: ...

    def authorization_epoch(self, principal: Principal) -> int: ...

    def is_authorized(self, actor_id: str, epoch: int) -> bool: ...


class StaticWriteSecurity:
    """In-process test fixture: exact origin, exact token, revocable epochs."""

    def __init__(self, *, allowed_origin: str, csrf_token: str, epoch: int = 1) -> None:
        self.allowed_origin = allowed_origin
        self.csrf_token = csrf_token
        self.epoch = epoch
        self.revoked: set[str] = set()

    def validate(self, principal: Principal, origin: str | None, token: str | None) -> bool:
        return origin == self.allowed_origin and token == self.csrf_token

    def authorization_epoch(self, principal: Principal) -> int:
        return self.epoch

    def is_authorized(self, actor_id: str, epoch: int) -> bool:
        return epoch == self.epoch and actor_id not in self.revoked

    def revoke(self, actor_id: str) -> None:
        self.revoked.add(actor_id)


class SessionWriteSecurity:
    """Real session-bound CSRF and authorization epoch checks."""

    def __init__(self, cfg: Config, auth: AuthService) -> None:
        self.cfg = cfg
        self.auth = auth
        self.allowed_origins = {cfg.public_origin}

    def validate(self, principal: Principal, origin: str | None, token: str | None) -> bool:
        if not validate_origin(origin, self.allowed_origins):
            return False
        return self.auth.validate_csrf_by_id(principal.session_id, token)

    def authorization_epoch(self, principal: Principal) -> int:
        return self.auth.epoch_by_id(principal.session_id)

    def is_authorized(self, actor_id: str, epoch: int) -> bool:
        return self.auth.is_authorized(actor_id, epoch)


class DenyWriteSecurity:
    def validate(self, principal: Principal, origin: str | None, token: str | None) -> bool:
        return False

    def authorization_epoch(self, principal: Principal) -> int:
        return 0

    def is_authorized(self, actor_id: str, epoch: int) -> bool:
        return False


def require_write_context(
    request: Request,
    principal: Principal | None = Depends(require_capability(Capability.FILES_WRITE)),
) -> WriteContext:
    if principal is None:
        raise unauthenticated()
    security = getattr(request.app.state, "write_security", None)
    if security is None:
        raise forbidden("csrf_unavailable")
    origin = request.headers.get("origin")
    token = request.headers.get("x-csrf-token")
    if not security.validate(principal, origin, token):
        raise forbidden("csrf_invalid")
    return WriteContext(
        principal=principal,
        origin=origin or "",
        csrf_token=token or "",
        epoch=security.authorization_epoch(principal),
    )


def validate_origin(origin: str | None, trusted_origins: set[str]) -> bool:
    """Exact scheme/host/port match; null/empty/forwarded values never count."""
    if not origin:
        return False
    if origin == "null":
        return False
    return origin in trusted_origins


__all__ = [
    "DenyWriteSecurity",
    "SessionWriteSecurity",
    "StaticWriteSecurity",
    "WriteContext",
    "WriteSecurity",
    "require_write_context",
    "validate_origin",
]
