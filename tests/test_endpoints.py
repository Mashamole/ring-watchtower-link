"""End-to-end tests for Watchtower Ring Video Analyzer routes, Ring API client, and worker."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import time
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest

import crypto_utils
import db
from main import app
import ring_client
import worker


TEST_CLIENT_ID = "test-ring-client-id"
TEST_CLIENT_SECRET = "test-ring-client-secret-at-least-32-bytes"
TEST_HMAC_KEY = "super-secret-ring-hmac-key"


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """Configure isolated temporary SQLite DB and clip storage directory per test."""
    db_path = tmp_path / "test_ring.db"
    clips_dir = tmp_path / "clips"
    clips_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("RING_CLIENT_ID", TEST_CLIENT_ID)
    monkeypatch.setenv("RING_CLIENT_SECRET", TEST_CLIENT_SECRET)
    monkeypatch.setenv("RING_HMAC_SIGNING_KEY", TEST_HMAC_KEY)
    monkeypatch.setenv("CLOUD_STORAGE_DIR", str(clips_dir))
    monkeypatch.setenv("DATABASE_PATH", str(db_path))
    monkeypatch.setenv("PORT", "8080")

    db.init_db(db_path)
    return {"db_path": db_path, "clips_dir": clips_dir}


def _sign_webhook(body_bytes: bytes, hmac_key: str = TEST_HMAC_KEY) -> str:
    digest = hmac.new(hmac_key.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def test_healthz_and_home_dashboard(test_env: dict[str, Path]) -> None:
    """GET /healthz, /, and /home return Watchtower health, link status, and clip counts."""
    with TestClient(app) as client:
        assert client.get("/healthz").json() == {"ok": True}

        resp_root = client.get("/")
        assert resp_root.status_code == 200
        assert "Watchtower Ring Video Analyzer" in resp_root.text

        resp_json = client.get("/home?format=json")
        assert resp_json.status_code == 200
        assert resp_json.json() == {
            "status": "healthy",
            "ring_linked": False,
            "recent_clips_count": 0,
            "total_clips_count": 0,
            "pending_unclaimed_tokens": 0,
        }

        user = db.get_or_create_user(test_env["db_path"], "test@example.com")
        db.put_claimed_token(
            test_env["db_path"],
            user_id=user["id"],
            ring_account_id="acct-9999",
            access_token="acc-123",
            refresh_token="ref-123",
            ring_email="test@example.com",
        )
        db.record_event_queued(test_env["db_path"], "evt-1", device_id="dev-1", event_type="motion_detected")
        db.update_event_status(test_env["db_path"], "evt-1", "analyzed", clip_path="/tmp/a.mp4")

        resp_after = client.get("/home", headers={"Accept": "application/json"})
        assert resp_after.status_code == 200
        data = resp_after.json()
        assert data["status"] == "healthy"
        assert data["ring_linked"] is True
        assert data["recent_clips_count"] == 1
        assert data["total_clips_count"] == 1


def test_developer_portal_get_probes(test_env: dict[str, Path]) -> None:
    """GET probes on Token Exchange and Webhook URLs return 200 for Ring portal validation."""
    with TestClient(app) as client:
        for path in ("/oauth/token", "/ring/token", "/webhooks/ring", "/ring/webhook"):
            resp = client.get(path)
            assert resp.status_code == 200
            assert resp.json() == {"status": "ok"}


def test_token_exchange_stores_unclaimed_and_cleans_stale(
    test_env: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /oauth/token exchanges code with required headers and purges >15m unclaimed tokens."""
    stale_time = time.time() - 1200
    db.put_unclaimed_token(
        db_path=test_env["db_path"],
        ring_account_id="stale-acct",
        access_token="stale-access",
        refresh_token="stale-refresh",
        now=stale_time,
    )

    seen_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        if "oauth/token" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "access_token": "fresh-access-token",
                    "refresh_token": "fresh-refresh-token",
                    "expires_in": 14400,
                    "token_type": "Bearer",
                },
            )
        if str(request.url).endswith("/v1/users/me"):
            return httpx.Response(
                200,
                json={
                    "data": {
                        "id": "ring-acct-42",
                        "type": "users",
                        "attributes": {"email": "Owner@Example.com"},
                    }
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    orig_async_client = httpx.AsyncClient

    def mocked_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(ring_client.httpx, "AsyncClient", mocked_async_client)

    with TestClient(app) as client:
        bad_resp = client.post(
            "/oauth/token",
            data={"code": "auth-code-1", "client_id": "wrong-client"},
        )
        assert bad_resp.status_code == 400

        resp = client.post(
            "/oauth/token",
            data={"code": "auth-code-1", "client_id": TEST_CLIENT_ID},
        )
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok"}

    # Verify required Watchtower headers (User-Agent + deterministic app Hardware_Id)
    expected_hw_id = crypto_utils.hardware_id_for(f"app:{TEST_CLIENT_ID}")
    assert len(seen_headers) == 2
    assert seen_headers[0]["hardware_id"] == expected_hw_id
    assert seen_headers[0]["user-agent"].startswith("WatchtowerAnalyzer/")

    unclaimed = db.list_unclaimed_tokens(test_env["db_path"])
    assert len(unclaimed) == 1
    assert unclaimed[0]["ring_account_id"] == "ring-acct-42"
    assert unclaimed[0]["ring_email"] == "Owner@Example.com"


def test_account_link_flow_freshness_nonce_and_session(
    test_env: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GET /ring/link validates freshness & nonce, finalizes integration, and sets session cookie."""
    db.put_unclaimed_token(
        db_path=test_env["db_path"],
        ring_account_id="ring-acct-77",
        access_token="link-access-token",
        refresh_token="link-refresh-token",
        ring_email="taylor@example.com",
    )

    api_requests: list[tuple[str, str, dict[str, Any], dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        api_requests.append((request.method, str(request.url), body, dict(request.headers)))
        return httpx.Response(200, json={"status": body.get("status", "awaiting")})

    transport = httpx.MockTransport(handler)
    orig_async_client = httpx.AsyncClient

    def mocked_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(ring_client.httpx, "AsyncClient", mocked_async_client)

    now_ms = int(time.time() * 1000)
    stale_ms = now_ms - (20 * 60 * 1000)
    valid_nonce = crypto_utils.compute_nonce(now_ms, "ring-acct-77", TEST_HMAC_KEY)
    stale_nonce = crypto_utils.compute_nonce(stale_ms, "ring-acct-77", TEST_HMAC_KEY)
    assert "=" not in valid_nonce

    with TestClient(app) as client:
        # Stale timestamp rejected
        stale_resp = client.get(f"/ring/link?time={stale_ms}&nonce={stale_nonce}")
        assert stale_resp.status_code == 401

        # Tampered nonce rejected
        bad_resp = client.get(f"/ring/link?time={now_ms}&nonce=tampered-nonce")
        assert bad_resp.status_code == 401

        # Valid link succeeds, sets httpOnly session cookie, and unlocks /api/session
        ok_resp = client.get(f"/ring/link?time={now_ms}&nonce={valid_nonce}")
        assert ok_resp.status_code == 200
        assert "Ring Account Linked" in ok_resp.text
        assert crypto_utils.SESSION_COOKIE_NAME in ok_resp.cookies

        sess_resp = client.get("/api/session")
        assert sess_resp.status_code == 200
        assert sess_resp.json() == {
            "authenticated": True,
            "linked": True,
            "email": "taylor@example.com",
        }

    assert len(api_requests) == 2
    assert api_requests[0][0] == "POST"
    assert api_requests[0][2] == {"account_identifier": "t***r@example.com", "nonce": valid_nonce}
    assert api_requests[1][0] == "PATCH"
    assert api_requests[1][2] == {"account_identifier": "t***r@example.com", "status": "completed"}
    assert api_requests[0][3]["hardware_id"] == crypto_utils.hardware_id_for("account:ring-acct-77")
    assert db.list_unclaimed_tokens(test_env["db_path"]) == []


def test_watchtower_devices_whep_and_account_deletion(
    test_env: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Authenticated Watchtower routes list devices, proxy WHEP streams, and delete data."""
    user = db.get_or_create_user(test_env["db_path"], "viewer@example.com")
    db.put_claimed_token(
        test_env["db_path"],
        user_id=user["id"],
        ring_account_id="acct-stream-1",
        access_token="valid-stream-token",
        refresh_token="ref-stream-1",
        ring_email="viewer@example.com",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/v1/devices?include=status,capabilities" in url:
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": "cam-1",
                            "type": "devices",
                            "attributes": {"name": "Front Door"},
                            "relationships": {
                                "status": {"data": {"type": "device_statuses", "id": "cam-1"}},
                                "capabilities": {"data": {"type": "device_capabilities", "id": "cam-1"}},
                            },
                        }
                    ],
                    "included": [
                        {"type": "device_statuses", "id": "cam-1", "attributes": {"online": True}},
                        {
                            "type": "device_capabilities",
                            "id": "cam-1",
                            "attributes": {"video": {"codecs": ["h264"], "max_resolution": "1080p"}},
                        },
                    ],
                },
            )
        if url.endswith("/media/streaming/whep/sessions"):
            return httpx.Response(
                201,
                text="v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n",
                headers={"Location": "https://api.amazonvision.com/v1/devices/cam-1/media/streaming/whep/sessions/sess-99"},
            )
        if url.endswith("/sessions/sess-99") and request.method == "DELETE":
            return httpx.Response(200)
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    orig_async_client = httpx.AsyncClient

    def mocked_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(ring_client.httpx, "AsyncClient", mocked_async_client)

    from config import get_settings
    cookie_val = crypto_utils.sign_session(user["id"], get_settings())

    with TestClient(app) as client:
        # Unauthenticated request rejected
        assert client.get("/api/devices").status_code == 401

        client.cookies.set(crypto_utils.SESSION_COOKIE_NAME, cookie_val)
        devs = client.get("/api/devices")
        assert devs.status_code == 200
        assert devs.json()["devices"][0]["name"] == "Front Door"
        assert devs.json()["devices"][0]["online"] is True

        stream_resp = client.post(
            "/api/devices/cam-1/stream",
            content="v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\n",
            headers={"Content-Type": "application/sdp"},
        )
        assert stream_resp.status_code == 201
        session_url = stream_resp.headers["X-Session-Url"]
        assert session_url.endswith("/sess-99")

        # SSRF guard blocks non-Ring teardown URLs
        bad_close = client.request("DELETE", "/api/stream", json={"sessionUrl": "https://evil.example/steal"})
        assert bad_close.status_code == 400

        ok_close = client.request("DELETE", "/api/stream", json={"sessionUrl": session_url})
        assert ok_close.status_code == 200

        # In-app account deletion wipes DB records and clears session cookie
        del_resp = client.delete("/api/account")
        assert del_resp.status_code == 200
        assert db.get_claimed_token(test_env["db_path"], user["id"]) is None
        assert db.get_user_by_id(test_env["db_path"], user["id"]) is None


def test_webhook_hmac_dedupe_removal_and_dispatch(
    test_env: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /webhooks/ring verifies X-Signature, dedupes request_id, handles removal, and dispatches."""
    processed_payloads: list[dict[str, Any]] = []

    async def fake_process(payload: dict[str, Any], settings: Any = None) -> None:
        processed_payloads.append(payload)

    monkeypatch.setattr(worker, "process_webhook_event", fake_process)

    motion_payload = {
        "meta": {"request_id": "req-motion-001", "account_id": "acct-wh-1"},
        "data": {
            "id": "evt-motion-001",
            "type": "motion_detected",
            "attributes": {
                "source": "doorbell-front",
                "timestamp": "2026-11-27T12:00:00Z",
            },
        },
    }
    raw_motion = json.dumps(motion_payload).encode("utf-8")
    valid_sig = _sign_webhook(raw_motion)

    with TestClient(app) as client:
        assert client.post("/webhooks/ring", content=raw_motion).status_code == 401
        assert (
            client.post(
                "/webhooks/ring",
                content=raw_motion,
                headers={"X-Signature": "sha256=deadbeef"},
            ).status_code
            == 401
        )

        ok_resp = client.post(
            "/webhooks/ring",
            content=raw_motion,
            headers={"Content-Type": "application/json", "X-Signature": valid_sig},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json()["status"] == "accepted"

        # Duplicate meta.request_id returns duplicate and does not re-queue
        dup_resp = client.post(
            "/webhooks/ring",
            content=raw_motion,
            headers={"Content-Type": "application/json", "X-Signature": valid_sig},
        )
        assert dup_resp.status_code == 200
        assert dup_resp.json()["status"] == "duplicate"

    assert len(processed_payloads) == 1

    # Seed user data and send app_integration_removed webhook -> immediate deletion
    user = db.get_or_create_user(test_env["db_path"], "remove@example.com")
    db.put_claimed_token(
        test_env["db_path"],
        user_id=user["id"],
        ring_account_id="acct-wh-1",
        access_token="tok",
        refresh_token="ref",
        ring_email="remove@example.com",
    )
    removal_payload = {
        "meta": {"request_id": "req-remove-001", "account_id": "acct-wh-1"},
        "data": {"type": "app_integration_removed", "attributes": {}},
    }
    raw_removal = json.dumps(removal_payload).encode("utf-8")
    with TestClient(app) as client:
        rem_resp = client.post(
            "/webhooks/ring",
            content=raw_removal,
            headers={"Content-Type": "application/json", "X-Signature": _sign_webhook(raw_removal)},
        )
        assert rem_resp.status_code == 200
        assert db.find_claimed_tokens_by_account_id(test_env["db_path"], "acct-wh-1") == []
        assert db.get_user_by_id(test_env["db_path"], user["id"]) is None


def test_worker_refreshes_expired_token_downloads_clip_and_analyzes(
    test_env: dict[str, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """worker.process_webhook_event refreshes expired tokens, saves MP4, and runs analyze_video."""
    user = db.get_or_create_user(test_env["db_path"], "worker@example.com")
    db.put_claimed_token(
        test_env["db_path"],
        user_id=user["id"],
        ring_account_id="acct-worker-1",
        access_token="expired-token",
        refresh_token="valid-refresh-token",
        expires_in=10,
        created_at=time.time() - 500,
    )

    analyzed_files: list[str] = []

    def fake_analyze(filepath: str) -> str:
        analyzed_files.append(filepath)
        return "person detected at front door"

    def handler(request: httpx.Request) -> httpx.Response:
        if "oauth/token" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "access_token": "refreshed-token",
                    "refresh_token": "rotated-refresh-token",
                    "expires_in": 14400,
                },
            )
        if str(request.url).endswith("/media/video/download"):
            assert request.headers["Authorization"] == "Bearer refreshed-token"
            assert request.headers["Hardware_Id"] == crypto_utils.hardware_id_for("account:acct-worker-1")
            return httpx.Response(200, content=b"\x00\x00\x00\x18ftypmp42fake-mp4-data")
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    orig_async_client = httpx.AsyncClient

    def mocked_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(ring_client.httpx, "AsyncClient", mocked_async_client)
    monkeypatch.setattr(worker, "analyze_video", fake_analyze)

    payload = {
        "meta": {"request_id": "req-ding-77", "account_id": "acct-worker-1"},
        "data": {
            "id": "evt-ding-77",
            "type": "button_press",
            "attributes": {
                "source": "doorbell-1",
                "timestamp": "2026-11-27T12:05:00Z",
            },
        },
    }
    db.record_event_queued(
        test_env["db_path"],
        "evt-ding-77",
        request_id="req-ding-77",
        ring_account_id="acct-worker-1",
        device_id="doorbell-1",
        event_type="button_press",
    )

    asyncio.run(worker.process_webhook_event(payload))

    token = db.get_claimed_token(test_env["db_path"], user["id"])
    assert token is not None
    assert token["access_token"] == "refreshed-token"
    assert token["refresh_token"] == "rotated-refresh-token"

    saved_files = list(test_env["clips_dir"].glob("*.mp4"))
    assert len(saved_files) == 1
    assert saved_files[0].read_bytes().startswith(b"\x00\x00\x00\x18ftypmp42")
    assert analyzed_files == [str(saved_files[0])]

    evt = db.get_event(test_env["db_path"], "evt-ding-77")
    assert evt is not None
    assert evt["status"] == "analyzed"
    assert evt["analysis_summary"] == "person detected at front door"


def test_legacy_sqlite_schema_migrates_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pre-Watchtower SQLite databases without ttl/analysis columns migrate cleanly on startup."""
    legacy_db = tmp_path / "legacy_ring.db"
    with sqlite3.connect(str(legacy_db)) as conn:
        conn.executescript(
            """
            CREATE TABLE unclaimed_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                access_token TEXT NOT NULL,
                refresh_token TEXT NOT NULL,
                token_type TEXT DEFAULT 'Bearer',
                expires_at REAL NOT NULL,
                scope TEXT,
                ring_account_id TEXT,
                created_at REAL NOT NULL
            );
            CREATE TABLE processed_events (
                event_id TEXT PRIMARY KEY,
                device_id TEXT,
                event_type TEXT,
                status TEXT NOT NULL,
                clip_path TEXT,
                error_message TEXT,
                created_at REAL NOT NULL,
                processed_at REAL
            );
            INSERT INTO processed_events (event_id, device_id, event_type, status, created_at)
            VALUES ('legacy-evt-1', 'dev-legacy', 'motion', 'analyzed', 1700000000.0);
            """
        )

    monkeypatch.setenv("RING_CLIENT_ID", TEST_CLIENT_ID)
    monkeypatch.setenv("RING_CLIENT_SECRET", TEST_CLIENT_SECRET)
    monkeypatch.setenv("RING_HMAC_SIGNING_KEY", TEST_HMAC_KEY)
    monkeypatch.setenv("CLOUD_STORAGE_DIR", str(tmp_path / "clips"))
    monkeypatch.setenv("DATABASE_PATH", str(legacy_db))

    with TestClient(app) as client:
        resp = client.get("/home?format=json")
        assert resp.status_code == 200
        assert resp.json()["total_clips_count"] == 1

