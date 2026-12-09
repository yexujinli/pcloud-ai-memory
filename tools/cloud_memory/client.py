"""Stdlib-only `/x/v1` client for the CLOUD-01 project API.

Design notes:
- Always uses `urllib.request.ProxyHandler({})` so loopback traffic to
  `http://127.0.0.1:18080` bypasses Windows system proxies.
- Sends explicit `Host: <api_host>` (e.g. `api.example.com`) required by
  `GuardMiddleware` host routing.
- Automatically issues and refreshes Bearer tokens, retrying once on HTTP 401.
- Never includes `client_secret` or access tokens in `__repr__`, exceptions, or logs.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterator


DEV_ROOT = Path(__file__).resolve().parents[2]
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_SAFE_LABEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class CloudApiError(RuntimeError):
    """Structured error returned by `/x/v1` or transport failures."""

    def __init__(self, status: int | None, code: str, detail: str = "") -> None:
        self.status = status
        self.code = code
        self.detail = detail
        msg = f"HTTP {status} ({code})" if status is not None else f"transport error ({code})"
        if detail:
            msg = f"{msg}: {detail}"
        super().__init__(msg)


@dataclass(frozen=True)
class ClientConfig:
    base_url: str
    api_host: str
    project_id: str
    client_id: str
    client_secret: str
    label: str
    project_name: str = ""
    scopes: tuple[str, ...] = ()
    config_path: Path | None = None
    wakeup: dict[str, Any] = field(default_factory=dict)
    allowed_upload_roots: tuple[str, ...] = ()

    def __repr__(self) -> str:
        return (
            f"ClientConfig(base_url={self.base_url!r}, api_host={self.api_host!r}, "
            f"project_id={self.project_id!r}, client_id={self.client_id!r}, "
            f"label={self.label!r}, client_secret='***')"
        )

    def public_dict(self) -> dict[str, Any]:
        wakeup_mode = str(self.wakeup.get("mode") or "disabled") if isinstance(self.wakeup, dict) else "disabled"
        return {
            "base_url": self.base_url,
            "api_host": self.api_host,
            "project_id": self.project_id,
            "project_name": self.project_name,
            "client_id": self.client_id,
            "label": self.label,
            "scopes": list(self.scopes),
            "config_path": str(self.config_path) if self.config_path else None,
            "wakeup_mode": wakeup_mode,
        }


def load_client_config(path: str | Path) -> ClientConfig:
    cfg_path = Path(path).expanduser().resolve()
    raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    for key in ("base_url", "api_host", "project_id", "client_id", "client_secret", "label"):
        val = raw.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"missing or invalid config field: {key}")
    label = raw["label"].strip()
    if not _SAFE_LABEL_RE.fullmatch(label):
        raise ValueError(f"invalid client label: {label!r}")
    scopes_raw = raw.get("scopes") or []
    scopes = tuple(str(s) for s in scopes_raw if isinstance(s, str))
    wakeup_raw = raw.get("wakeup")
    wakeup = dict(wakeup_raw) if isinstance(wakeup_raw, dict) else {}
    roots_raw = raw.get("allowed_upload_roots") or []
    allowed_upload_roots = tuple(
        str(r).strip() for r in roots_raw if isinstance(r, str) and r.strip()
    )
    return ClientConfig(
        base_url=raw["base_url"].strip().rstrip("/"),
        api_host=raw["api_host"].strip(),
        project_id=raw["project_id"].strip(),
        client_id=raw["client_id"].strip(),
        client_secret=raw["client_secret"].strip(),
        label=label,
        project_name=str(raw.get("project_name") or "").strip(),
        scopes=scopes,
        config_path=cfg_path,
        wakeup=wakeup,
        allowed_upload_roots=allowed_upload_roots,
    )


def default_cache_dir(cfg: ClientConfig, dev_root: Path | None = None) -> Path:
    root = dev_root or DEV_ROOT
    return root / ".local" / "cloud-cache" / cfg.project_id / cfg.label


def safe_cache_relpath(remote_path: str) -> PurePosixPath:
    """Validate and convert a project POSIX path into a safe relative path."""
    cleaned = remote_path.replace("\\", "/").strip()
    if not cleaned or cleaned.startswith("/") or ":" in cleaned.split("/")[0]:
        raise ValueError(f"unsafe remote path: {remote_path!r}")
    parts = cleaned.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise ValueError(f"unsafe remote path segment: {remote_path!r}")
    return PurePosixPath(*parts)


def atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with open(tmp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        os.replace(tmp, path)
        if mode is not None:
            try:
                os.chmod(path, mode)
            except OSError:
                pass
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, payload: Any, *, mode: int | None = None) -> None:
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    atomic_write_bytes(path, raw, mode=mode)


def _parse_error_code(body: bytes, fallback: str) -> str:
    try:
        parsed = json.loads(body.decode("utf-8", errors="replace"))
        if isinstance(parsed, dict):
            err = parsed.get("error")
            if isinstance(err, dict) and isinstance(err.get("code"), str):
                return err["code"]
            if isinstance(parsed.get("code"), str):
                return parsed["code"]
    except Exception:
        pass
    return fallback


class CloudMemoryClient:
    """Thread-safe-enough single-client wrapper for `/x/v1`."""

    TOKEN_REFRESH_MARGIN_MS = 60_000

    def __init__(self, cfg: ClientConfig, *, timeout: float = 20.0) -> None:
        self.cfg = cfg
        self.timeout = timeout
        self._access_token: str | None = None
        self._expires_at_ms: int = 0

    def __repr__(self) -> str:
        return f"CloudMemoryClient(project_id={self.cfg.project_id!r}, label={self.cfg.label!r})"

    def _raw_request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json_body: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> tuple[int, bytes, dict[str, str]]:
        headers = {"Host": self.cfg.api_host}
        data: bytes | None = None
        if json_body is not None:
            data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            self.cfg.base_url + path,
            data=data,
            method=method,
            headers=headers,
        )
        try:
            with _NO_PROXY_OPENER.open(req, timeout=timeout or self.timeout) as resp:
                return resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), {k.lower(): v for k, v in exc.headers.items()}
        except urllib.error.URLError as exc:
            raise CloudApiError(None, "network_unreachable", str(exc.reason)) from None
        except TimeoutError:
            raise CloudApiError(None, "timeout", "request timed out") from None

    def issue_token(self) -> dict[str, Any]:
        status, body, _ = self._raw_request(
            "POST",
            "/x/v1/auth/token",
            json_body={
                "client_id": self.cfg.client_id,
                "client_secret": self.cfg.client_secret,
            },
        )
        if status != 200:
            code = _parse_error_code(body, "auth_failed")
            self._access_token = None
            self._expires_at_ms = 0
            raise CloudApiError(status, code)
        parsed = json.loads(body.decode("utf-8"))
        token = parsed.get("access_token")
        if not isinstance(token, str) or not token:
            raise CloudApiError(500, "invalid_token_response")
        self._access_token = token
        self._expires_at_ms = int(parsed.get("expires_at_ms") or 0)
        return {
            "client_id": parsed.get("client_id"),
            "project_id": parsed.get("project_id"),
            "expires_at_ms": self._expires_at_ms,
            "scopes": parsed.get("scopes") or [],
        }

    def ensure_token(self, *, force_refresh: bool = False) -> str:
        now_ms = int(time.time() * 1000)
        if (
            force_refresh
            or not self._access_token
            or now_ms + self.TOKEN_REFRESH_MARGIN_MS >= self._expires_at_ms
        ):
            self.issue_token()
        assert self._access_token is not None
        return self._access_token

    def _authed_request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        expected_statuses: tuple[int, ...] = (200,),
        timeout: float | None = None,
    ) -> tuple[int, bytes, dict[str, str]]:
        token = self.ensure_token()
        status, body, headers = self._raw_request(
            method, path, token=token, json_body=json_body, timeout=timeout
        )
        if status == 401:
            token = self.ensure_token(force_refresh=True)
            status, body, headers = self._raw_request(
                method, path, token=token, json_body=json_body, timeout=timeout
            )
        if status not in expected_statuses:
            raise CloudApiError(status, _parse_error_code(body, f"http_{status}"))
        return status, body, headers

    def health(self) -> dict[str, Any]:
        status, body, _ = self._raw_request("GET", "/health", timeout=5.0)
        if status != 200:
            raise CloudApiError(status, _parse_error_code(body, "health_failed"))
        return json.loads(body.decode("utf-8"))

    def get_project(self) -> dict[str, Any]:
        _, body, _ = self._authed_request("GET", f"/x/v1/projects/{self.cfg.project_id}")
        return json.loads(body.decode("utf-8"))

    def list_files(self) -> list[dict[str, Any]]:
        _, body, _ = self._authed_request("GET", f"/x/v1/projects/{self.cfg.project_id}/files")
        parsed = json.loads(body.decode("utf-8"))
        return list(parsed.get("files") or [])

    def publish_file(
        self,
        path: str,
        content: bytes,
        *,
        base_version: int | None = None,
        idempotency_key: str | None = None,
        media_type: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(content, (bytes, bytearray)) or len(content) == 0:
            raise ValueError("content must be non-empty bytes")
        digest = hashlib.sha256(content).hexdigest()
        payload: dict[str, Any] = {
            "path": path,
            "content_b64": base64.b64encode(bytes(content)).decode("ascii"),
            "sha256": digest,
            "idempotency_key": idempotency_key or f"{self.cfg.label}-{uuid.uuid4().hex}",
        }
        if base_version is not None:
            payload["base_version"] = int(base_version)
        if media_type is not None:
            payload["media_type"] = media_type
        _, body, _ = self._authed_request(
            "POST",
            f"/x/v1/projects/{self.cfg.project_id}/files/versions",
            json_body=payload,
            expected_statuses=(200, 201),
        )
        return json.loads(body.decode("utf-8"))

    def download_version(
        self,
        file_id: str,
        version_id: str,
        *,
        expected_sha256: str | None = None,
    ) -> tuple[bytes, dict[str, Any]]:
        _, body, headers = self._authed_request(
            "GET",
            f"/x/v1/projects/{self.cfg.project_id}/files/{urllib.parse.quote(file_id, safe='')}/versions/{urllib.parse.quote(version_id, safe='')}/content",
            expected_statuses=(200,),
            timeout=60.0,
        )
        actual_sha = hashlib.sha256(body).hexdigest()
        header_sha = headers.get("x-project-sha256")
        if header_sha and actual_sha != header_sha:
            raise CloudApiError(502, "sha_mismatch_header", "downloaded content does not match server header")
        if expected_sha256 and actual_sha != expected_sha256:
            raise CloudApiError(502, "sha_mismatch_expected", "downloaded content does not match event digest")
        meta = {
            "file_id": file_id,
            "version_id": headers.get("x-project-version-id") or version_id,
            "version": int(headers["x-project-version"]) if headers.get("x-project-version", "").isdigit() else None,
            "sha256": actual_sha,
            "size": len(body),
        }
        return body, meta

    def list_events(self, *, after: int = 0, limit: int = 50) -> dict[str, Any]:
        qs = urllib.parse.urlencode({"after": int(after), "limit": int(limit)})
        _, body, _ = self._authed_request(
            "GET", f"/x/v1/projects/{self.cfg.project_id}/events?{qs}"
        )
        return json.loads(body.decode("utf-8"))

    def add_receipt(
        self,
        event_id: str,
        status: str,
        *,
        error_code: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"event_id": event_id, "status": status}
        if error_code:
            payload["error_code"] = error_code
        _, body, _ = self._authed_request(
            "POST",
            "/x/v1/receipts",
            json_body=payload,
            expected_statuses=(200, 202),
        )
        return json.loads(body.decode("utf-8"))

    def iter_sse_events(
        self,
        *,
        after: int = 0,
        read_timeout: float = 45.0,
    ) -> Iterator[dict[str, Any]]:
        """Yield parsed SSE frames from `/x/v1/projects/{id}/events/stream`.

        Each yielded dict has shape:
            {"event": <event_name>, "id": <str|None>, "data": <parsed_json_or_str>}
        Heartbeat comment lines (`: ping`) are ignored so the read timeout
        remains healthy while the server is alive.
        """
        token = self.ensure_token()
        url = f"{self.cfg.base_url}/x/v1/projects/{self.cfg.project_id}/events/stream?after={int(after)}"
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Host": self.cfg.api_host,
                "Authorization": f"Bearer {token}",
                "Accept": "text/event-stream",
                "Cache-Control": "no-cache",
            },
        )
        try:
            resp = _NO_PROXY_OPENER.open(req, timeout=read_timeout)
        except urllib.error.HTTPError as exc:
            body = exc.read()
            if exc.code == 401:
                token = self.ensure_token(force_refresh=True)
                req.remove_header("Authorization")
                req.add_header("Authorization", f"Bearer {token}")
                try:
                    resp = _NO_PROXY_OPENER.open(req, timeout=read_timeout)
                except urllib.error.HTTPError as exc2:
                    raise CloudApiError(exc2.code, _parse_error_code(exc2.read(), "sse_auth_failed")) from None
            else:
                raise CloudApiError(exc.code, _parse_error_code(body, f"http_{exc.code}")) from None
        except urllib.error.URLError as exc:
            raise CloudApiError(None, "network_unreachable", str(exc.reason)) from None

        with resp:
            event_name = "message"
            event_id: str | None = None
            data_lines: list[str] = []
            while True:
                raw_line = resp.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if line == "":
                    if data_lines:
                        raw_data = "\n".join(data_lines)
                        try:
                            parsed_data: Any = json.loads(raw_data)
                        except json.JSONDecodeError:
                            parsed_data = raw_data
                        yield {"event": event_name, "id": event_id, "data": parsed_data}
                    event_name = "message"
                    event_id = None
                    data_lines = []
                    continue
                if line.startswith(":"):
                    continue
                if ":" in line:
                    field, value = line.split(":", 1)
                    if value.startswith(" "):
                        value = value[1:]
                else:
                    field, value = line, ""
                if field == "event":
                    event_name = value
                elif field == "id":
                    event_id = value
                elif field == "data":
                    data_lines.append(value)
