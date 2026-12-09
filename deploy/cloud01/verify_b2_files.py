#!/usr/bin/env python3
"""CLOUD-01 B2 remote file roundtrip verification (stdlib only).

Verifies the deployed files backend over an SSH local port forward:
  Mode 1 (default):
    1. /health -> 200
    2. /ready -> 404 (disabled in production)
    3. /x/v1/projects (api host) -> 404 (project API disabled)
    4. /auth/status -> initialized=True, access_mode=ssh_tunnel, turnstile_required=False
    5. /auth/challenge + /auth/login -> session cookie + CSRF token
    6. Chunked upload -> commit -> poll job to committed
    7. Download file -> verify SHA-256 matches uploaded bytes
  Mode 2 (when PCLOUD_VERIFY_FILE_ID and PCLOUD_VERIFY_SHA256 are set):
    Login -> download file -> verify SHA-256 matches (post-restart check).
  Optional cleanup: set PCLOUD_DELETE_AFTER_VERIFY=1 to delete the test file.
"""
from __future__ import annotations

import hashlib
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid


def _request(opener, method: str, url: str, *, headers=None, body: bytes | None = None, timeout: float = 30.0):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers)


def _login(opener, base: str, password: str) -> str:
    st, raw, _ = _request(opener, "GET", base + "/auth/challenge")
    if st != 200:
        raise RuntimeError(f"challenge failed: HTTP {st}")
    ch = json.loads(raw)
    payload = json.dumps({
        "challenge_id": ch["challenge_id"],
        "nonce": ch["nonce"],
        "password": password,
        "turnstile_token": "",
    }).encode("utf-8")
    st, raw, _ = _request(
        opener,
        "POST",
        base + "/auth/login",
        headers={"Content-Type": "application/json", "Origin": base},
        body=payload,
    )
    if st != 200:
        raise RuntimeError(f"login failed: HTTP {st}")
    data = json.loads(raw)
    return data["csrf_token"]


def main() -> int:
    base = os.environ.get("PCLOUD_BASE_URL", "http://localhost:18080").rstrip("/")
    password = os.environ["PCLOUD_PASSWORD"]
    verify_file_id = os.environ.get("PCLOUD_VERIFY_FILE_ID", "").strip()
    verify_sha256 = os.environ.get("PCLOUD_VERIFY_SHA256", "").strip()
    delete_after = os.environ.get("PCLOUD_DELETE_AFTER_VERIFY", "0") == "1"

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    results = []

    if verify_file_id and verify_sha256:
        csrf = _login(opener, base, password)
        st, downloaded, _ = _request(opener, "GET", f"{base}/f/api/files/{verify_file_id}/download")
        dl_sha = hashlib.sha256(downloaded).hexdigest() if st == 200 else ""
        results.append({
            "check": "post_restart_download",
            "status": st,
            "ok": st == 200 and dl_sha == verify_sha256,
            "sha256": dl_sha,
            "size": len(downloaded),
        })
        if delete_after and st == 200:
            del_st, _, _ = _request(
                opener,
                "DELETE",
                f"{base}/f/api/files/{verify_file_id}",
                headers={"Origin": base, "X-CSRF-Token": csrf, "Idempotency-Key": f"b2-del-{uuid.uuid4().hex}"},
            )
            results.append({"check": "cleanup_delete", "status": del_st, "ok": del_st in (200, 202, 204)})
        summary = {"mode": "post_restart", "all_passed": all(r["ok"] for r in results), "results": results}
        print(json.dumps(summary, ensure_ascii=False))
        return 0 if summary["all_passed"] else 1

    # 1. /health
    st, _, _ = _request(opener, "GET", base + "/health")
    results.append({"check": "health", "status": st, "ok": st == 200})

    # 2. /ready must be 404 in production
    st, _, _ = _request(opener, "GET", base + "/ready")
    results.append({"check": "ready_disabled", "status": st, "ok": st == 404})

    # 3. /x/v1 must be 404 when PCLOUD_PROJECT_API=0
    st, _, _ = _request(opener, "GET", base + "/x/v1/projects", headers={"Host": "api.example.com"})
    results.append({"check": "project_api_disabled", "status": st, "ok": st == 404})

    # 4. /auth/status
    st, raw, _ = _request(opener, "GET", base + "/auth/status")
    status_json = json.loads(raw or b"{}") if st == 200 else {}
    results.append({
        "check": "auth_status",
        "status": st,
        "ok": (
            st == 200
            and status_json.get("initialized") is True
            and status_json.get("access_mode") == "ssh_tunnel"
            and status_json.get("turnstile_required") is False
        ),
    })

    # 5. Login
    csrf = _login(opener, base, password)
    results.append({"check": "login", "status": 200, "ok": bool(csrf)})

    # 6. Chunked upload -> commit -> poll job
    payload_bytes = (f"pcloud B2 verification payload {uuid.uuid4().hex}\n".encode("utf-8")) * 128
    payload_sha = hashlib.sha256(payload_bytes).hexdigest()
    filename = f"b2-verify-{uuid.uuid4().hex[:8]}.txt"
    chunk_size = 262144
    write_headers = {"Origin": base, "X-CSRF-Token": csrf}

    st, raw, _ = _request(
        opener,
        "POST",
        base + "/f/api/uploads",
        headers={**write_headers, "Content-Type": "application/json", "Idempotency-Key": f"b2-create-{uuid.uuid4().hex}"},
        body=json.dumps({
            "name": filename,
            "size": len(payload_bytes),
            "chunk_size": chunk_size,
            "collision_action": "keep_both",
        }).encode("utf-8"),
    )
    up_json = json.loads(raw or b"{}") if st == 201 else {}
    upload_id = up_json.get("upload_id")
    results.append({"check": "create_upload", "status": st, "ok": st == 201 and bool(upload_id)})
    if not upload_id:
        print(json.dumps({"all_passed": False, "results": results}, ensure_ascii=False))
        return 1

    st, _, _ = _request(
        opener,
        "PUT",
        f"{base}/f/api/uploads/{upload_id}/chunks/0",
        headers={**write_headers, "Content-Type": "application/octet-stream", "X-Chunk-SHA256": payload_sha},
        body=payload_bytes,
    )
    results.append({"check": "put_chunk_0", "status": st, "ok": st == 204})

    st, raw, _ = _request(
        opener,
        "POST",
        f"{base}/f/api/uploads/{upload_id}/complete",
        headers={**write_headers, "Idempotency-Key": f"b2-complete-{uuid.uuid4().hex}"},
    )
    comp_json = json.loads(raw or b"{}") if st == 202 else {}
    job_id = comp_json.get("job_id")
    results.append({"check": "complete_upload", "status": st, "ok": st == 202 and bool(job_id)})

    file_id = None
    job_state = None
    if job_id:
        for _ in range(50):
            time.sleep(0.2)
            jst, jraw, _ = _request(opener, "GET", f"{base}/f/api/jobs/{job_id}")
            if jst == 200:
                jj = json.loads(jraw)
                job_state = jj.get("state")
                if job_state == "committed":
                    file_id = jj.get("file_id")
                    break
                if job_state == "failed":
                    break
    results.append({"check": "job_committed", "state": job_state, "ok": job_state == "committed" and bool(file_id)})

    # 7. Download & SHA-256 verification
    if file_id:
        st, downloaded, _ = _request(opener, "GET", f"{base}/f/api/files/{file_id}/download")
        dl_sha = hashlib.sha256(downloaded).hexdigest() if st == 200 else ""
        results.append({
            "check": "download_sha256",
            "status": st,
            "ok": st == 200 and dl_sha == payload_sha,
            "expected_sha256": payload_sha,
            "actual_sha256": dl_sha,
            "size": len(downloaded),
        })
    else:
        results.append({"check": "download_sha256", "ok": False})

    summary = {
        "mode": "roundtrip",
        "all_passed": all(r["ok"] for r in results),
        "file_id": file_id,
        "sha256": payload_sha,
        "size": len(payload_bytes),
        "results": results,
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
