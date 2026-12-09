"""Uniform error shape for the skeleton: no stack traces, no request bodies."""

from __future__ import annotations

from typing import Any

ERR_PREFIX = "urn:pcloud:error:"


class ApiError(Exception):
    def __init__(self, status: int, code: str, *, detail: str | None = None, headers: dict[str, str] | None = None) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.detail = detail
        self.headers = headers or {}

    def payload(self, request_id: str) -> dict[str, Any]:
        return {
            "type": f"{ERR_PREFIX}{self.code}",
            "status": self.status,
            "code": self.code,
            "request_id": request_id,
        }


def unauthenticated() -> ApiError:
    return ApiError(401, "unauthenticated", headers={"WWW-Authenticate": "Bearer"})


def forbidden(reason: str = "forbidden") -> ApiError:
    return ApiError(403, reason)


def not_found() -> ApiError:
    return ApiError(404, "not_found")


def not_implemented() -> ApiError:
    return ApiError(501, "not_implemented")


__all__ = [
    "ApiError",
    "forbidden",
    "not_found",
    "not_implemented",
    "unauthenticated",
]
