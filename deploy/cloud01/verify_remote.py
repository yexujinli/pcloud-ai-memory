#!/usr/bin/env python3
"""CLOUD-01 remote verification client (stdlib only).

Environment:
  PCLOUD_BASE_URL   e.g. https://api.example (must point at the api host)
  PCLOUD_API_HOST   Host header authority used for /x/v1 (default from URL)
  PCLOUD_CLIENT_ID / PCLOUD_CLIENT_SECRET / PCLOUD_PROJECT_ID
Checks: token, project scope, publish, download+hash, catch-up, SSE single event,
receipt, and that a wrong token is rejected. Prints a JSON summary; no secrets.
"""
import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid


def call(base, host, method, path, token=None, body=None):
    headers = {"Host": host}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers)


def main():
    base = os.environ["PCLOUD_BASE_URL"].rstrip("/")
    host = os.environ.get("PCLOUD_API_HOST") or urllib.parse.urlsplit(base).netloc
    client_id = os.environ["PCLOUD_CLIENT_ID"]
    secret = os.environ["PCLOUD_CLIENT_SECRET"]
    project = os.environ["PCLOUD_PROJECT_ID"]
    results = []

    status, body, _ = call(base, host, "POST", "/x/v1/auth/token",
                           body={"client_id": client_id, "client_secret": secret})
    token = json.loads(body or b"{}").get("access_token")
    results.append({"check": "token", "status": status, "ok": bool(token)})
    if not token:
        print(json.dumps({"all_passed": False, "results": results}))
        return 1

    status, body, _ = call(base, host, "GET", "/x/v1/projects/%s" % project, token)
    results.append({"check": "project", "status": status, "ok": status == 200})

    content = ("# CLOUD-01 remote verification\n\nid: %s\n" % uuid.uuid4().hex).encode()
    digest = hashlib.sha256(content).hexdigest()
    status, body, _ = call(base, host, "POST", "/x/v1/projects/%s/files/versions" % project, token,
                           {"path": "verify/cloud01.txt", "content_b64": base64.b64encode(content).decode(),
                            "sha256": digest, "idempotency_key": "remote-verify-" + uuid.uuid4().hex})
    published = json.loads(body or b"{}")
    results.append({"check": "publish", "status": status, "ok": status == 201, "seq": published.get("seq")})

    if published.get("file_id"):
        status, downloaded, headers = call(
            base, host, "GET", "/x/v1/projects/%s/files/%s/versions/%s/content"
            % (project, published["file_id"], published["version_id"]), token)
        results.append({"check": "download_hash", "status": status,
                        "ok": status == 200 and hashlib.sha256(downloaded).hexdigest() == digest})
        status, body, _ = call(base, host, "POST", "/x/v1/receipts", token,
                               {"event_id": published["event_id"], "status": "downloaded"})
        results.append({"check": "receipt", "status": status, "ok": status in (200, 202)})

    status, body, _ = call(base, host, "GET", "/x/v1/projects/%s/events?after=0&limit=10" % project, token)
    events = json.loads(body or b"{}").get("events", []) if status == 200 else []
    results.append({"check": "catchup", "status": status, "ok": bool(events), "events": len(events)})

    # SSE: read one event with a short timeout.
    req = urllib.request.Request(base + "/x/v1/projects/%s/events/stream?after=0" % project,
                                 headers={"Host": host, "Authorization": "Bearer " + token,
                                          "Accept": "text/event-stream"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            got = False
            for _ in range(40):
                line = resp.readline()
                if not line:
                    break
                if line.startswith(b"data:"):
                    got = True
                    break
            results.append({"check": "sse", "status": 200, "ok": got})
    except Exception as exc:  # noqa: BLE001 - reported, not hidden
        results.append({"check": "sse", "status": None, "ok": False, "error": type(exc).__name__})

    status, body, _ = call(base, host, "GET", "/x/v1/projects/%s/files" % project, "invalid-token")
    results.append({"check": "bad_token_rejected", "status": status, "ok": status == 401})

    summary = {"all_passed": all(item["ok"] for item in results), "results": results}
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
