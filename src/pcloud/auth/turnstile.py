"""Cloudflare Turnstile server-side verification (DEV-04B).

The production path uses only the fixed official Siteverify endpoint, a bounded
timeout, TLS verification and one attempt per login operation. Tests inject a
``TurnstileVerifier`` implementation into the test app; no HTTP/header/env/CLI
switch can replace it on the ordinary app.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Protocol

SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
MAX_TOKEN_CHARS = 2048
TOKEN_TTL_MS = 300_000


class TurnstileError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class TurnstileResult:
    success: bool
    error_codes: tuple[str, ...] = ()


class TurnstileVerifier(Protocol):
    def verify(self, *, token: str, remote_ip: str, nonce: str, now_ms: int) -> TurnstileResult: ...


class SiteverifyVerifier:
    """Official HTTPS Siteverify adapter with strict field checks."""

    def __init__(self, secret: str, *, expected_hostname: str, timeout_s: float = 5.0) -> None:
        if not secret:
            raise TurnstileError("turnstile_secret_missing")
        if not expected_hostname:
            raise TurnstileError("turnstile_hostname_missing")
        self._secret = secret
        self._expected_hostname = expected_hostname.lower().rstrip(".")
        self._timeout_s = timeout_s

    def verify(self, *, token: str, remote_ip: str, nonce: str, now_ms: int) -> TurnstileResult:
        if not token or len(token) > MAX_TOKEN_CHARS:
            return TurnstileResult(False, ("invalid_token_length",))
        body = urllib.parse.urlencode({
            "secret": self._secret,
            "response": token,
            "remoteip": remote_ip,
            "idempotency_key": str(uuid.uuid4()),
        }).encode()
        request = urllib.request.Request(
            SITEVERIFY_URL, data=body, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout_s) as response:
                raw = response.read(16 * 1024)
        except (urllib.error.URLError, TimeoutError, OSError):
            return TurnstileResult(False, ("network_error",))
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return TurnstileResult(False, ("malformed_response",))
        if not isinstance(payload, dict) or payload.get("success") is not True:
            codes = payload.get("error-codes") if isinstance(payload, dict) else None
            return TurnstileResult(False, tuple(codes) if isinstance(codes, list) else ("rejected",))
        if str(payload.get("hostname", "")).lower().rstrip(".") != self._expected_hostname:
            return TurnstileResult(False, ("hostname_mismatch",))
        if payload.get("action") != "login":
            return TurnstileResult(False, ("action_mismatch",))
        if payload.get("cdata") != nonce:
            return TurnstileResult(False, ("cdata_mismatch",))
        try:
            raw_ts = payload.get("challenge_ts", 0)
            if isinstance(raw_ts, str) and any(ch.isalpha() for ch in raw_ts):
                import datetime as _dt

                parsed = _dt.datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                challenge_at_ms = int(parsed.timestamp() * 1000)
            else:
                challenge_at_ms = int(float(raw_ts) * 1000)
        except (TypeError, ValueError):
            return TurnstileResult(False, ("challenge_time_invalid",))
        if challenge_at_ms <= 0 or now_ms - challenge_at_ms > TOKEN_TTL_MS or challenge_at_ms > now_ms + 5_000:
            return TurnstileResult(False, ("challenge_expired",))
        return TurnstileResult(True)


class InjectedVerifier:
    """Only the test assembly builds this; it is never activated by request data."""

    def __init__(self, result: bool = True) -> None:
        self.result = result
        self.calls: list[dict[str, object]] = []

    def verify(self, *, token: str, remote_ip: str, nonce: str, now_ms: int) -> TurnstileResult:
        self.calls.append({"token": token, "remote_ip": remote_ip, "nonce": nonce, "now_ms": now_ms})
        if not token or len(token) > MAX_TOKEN_CHARS:
            return TurnstileResult(False, ("invalid_token_length",))
        return TurnstileResult(self.result, () if self.result else ("test_rejected",))


__all__ = [
    "InjectedVerifier",
    "MAX_TOKEN_CHARS",
    "SITEVERIFY_URL",
    "SiteverifyVerifier",
    "TOKEN_TTL_MS",
    "TurnstileError",
    "TurnstileResult",
    "TurnstileVerifier",
]
