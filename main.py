"""FastAPI backend adopting Ring Watchtower sample setup + clip download/analysis pipeline."""

from __future__ import annotations

from contextlib import asynccontextmanager
import html
import json
import logging
from pathlib import Path
from typing import Any, Optional, Union
import uuid

from fastapi import BackgroundTasks, FastAPI, Form, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse

from config import Settings, get_settings
import crypto_utils
import db
import ring_client
import worker

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

_STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite schema and prune expired unclaimed tokens on startup."""
    settings = get_settings()
    db.init_db(settings.database_path)
    settings.cloud_storage_dir.mkdir(parents=True, exist_ok=True)
    removed = db.cleanup_expired_unclaimed_tokens(
        settings.database_path,
        ttl_seconds=settings.unclaimed_token_ttl_seconds,
    )
    if removed:
        logger.info("Cleaned up %d expired unclaimed tokens on startup", removed)
    yield


app = FastAPI(
    title="Watchtower Ring Video Analyzer",
    version="1.1.0",
    lifespan=lifespan,
)


def _set_session_cookie(response: Response, user_id: str, settings: Settings, request: Request) -> None:
    token = crypto_utils.sign_session(user_id, settings)
    is_https = (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
    )
    response.set_cookie(
        key=crypto_utils.SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=crypto_utils.SESSION_TTL_MS // 1000,
        path="/",
    )


def _require_user(request: Request, settings: Settings) -> str:
    cookie_val = request.cookies.get(crypto_utils.SESSION_COOKIE_NAME)
    user_id = crypto_utils.verify_session(cookie_val, settings)
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="not authenticated",
        )
    return user_id


def _handle_ring_api_error(exc: Exception, fallback: str) -> HTTPException:
    if isinstance(exc, ring_client.RelinkRequiredError):
        return HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="relink_required",
        )
    if isinstance(exc, ring_client.RingAPIError):
        if exc.status == 429:
            headers = {"Retry-After": exc.retry_after} if exc.retry_after else None
            return HTTPException(status_code=429, detail="rate_limited", headers=headers)
        if exc.status == 503:
            return HTTPException(status_code=503, detail="unavailable")
        return HTTPException(status_code=502, detail=fallback)
    return HTTPException(status_code=502, detail=fallback)


# ── Health & Homepage Routes (Watchtower `/` + `/home`) ──────────────────────


@app.get("/healthz")
async def healthz() -> dict[str, bool]:
    """Watchtower health check endpoint."""
    return {"ok": True}


@app.get("/", response_model=None)
@app.get("/home", response_model=None)
async def home(
    request: Request,
    format: Optional[str] = Query(default=None),
) -> Union[HTMLResponse, JSONResponse]:
    """App Homepage URL returning Watchtower dashboard HTML or JSON status."""
    settings = get_settings()
    stats = db.get_dashboard_stats(settings.database_path)

    accept = request.headers.get("accept", "")
    wants_json = format == "json" or (
        "application/json" in accept and "text/html" not in accept
    )
    if wants_json:
        return JSONResponse(
            {
                "status": "healthy",
                "ring_linked": stats["is_linked"],
                "recent_clips_count": stats["recent_clips_count"],
                "total_clips_count": stats["total_clips_count"],
                "pending_unclaimed_tokens": stats["pending_unclaimed_tokens"],
            }
        )

    if _STATIC_INDEX.exists():
        return HTMLResponse(content=_STATIC_INDEX.read_text(encoding="utf-8"))
    return HTMLResponse(content="<h1>Watchtower Ring Video Analyzer</h1><p>Healthy</p>")


# ── Account Linking Routes (Watchtower `/oauth/token`, `/ring/link`, `/api/link`) ─


@app.get("/oauth/token")
@app.get("/ring/token")
async def ring_token_probe() -> JSONResponse:
    """Ring Developer Portal GET reachability probe for Token Exchange URL."""
    return JSONResponse({"status": "ok"})


@app.post("/oauth/token")
@app.post("/ring/token")
async def ring_token_exchange(
    code: str = Form(...),
    client_id: Optional[str] = Form(default=None),
) -> JSONResponse:
    """Token Exchange URL: exchange Ring auth code, look up /v1/users/me, store unclaimed."""
    settings = get_settings()
    if client_id and settings.ring_client_id and client_id != settings.ring_client_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid client_id.",
        )

    try:
        tokens = await ring_client.exchange_authorization_code(code, settings)
    except (ring_client.RingAPIError, Exception) as exc:
        logger.error("Ring OAuth token exchange failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="token exchange failed",
        ) from exc

    access_token = tokens.get("access_token")
    refresh_token = tokens.get("refresh_token")
    if not access_token or not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Ring OAuth response missing tokens.",
        )

    ring_account_id: str | None = (
        tokens.get("account_id") or tokens.get("user_id") or tokens.get("sub")
    )
    ring_email: str | None = tokens.get("email")

    if not ring_account_id or not ring_email:
        try:
            user_payload = await ring_client.get_ring_user(access_token, settings)
            fetched_id, fetched_email = ring_client.extract_user_identity(user_payload)
            ring_account_id = ring_account_id or fetched_id
            ring_email = ring_email or fetched_email
        except Exception as exc:
            logger.warning("Could not fetch /v1/users/me during token exchange: %s", exc)

    if not ring_account_id:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="could not resolve Ring account id",
        )

    db.put_unclaimed_token(
        db_path=settings.database_path,
        ring_account_id=str(ring_account_id),
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=int(tokens.get("expires_in", ring_client.DEFAULT_EXPIRES_IN)),
        token_type=tokens.get("token_type", "Bearer"),
        ring_email=ring_email,
        ttl_seconds=settings.unclaimed_token_ttl_seconds,
    )
    return JSONResponse({"status": "ok"})


async def _finalize_link(
    *,
    time_value: str,
    nonce: str,
    settings: Settings,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Watchtower passwordless link validation & Ring app-integrations finalization."""
    if not crypto_utils.is_fresh_link_time(time_value, max_age_seconds=settings.link_max_age_seconds):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Expired or invalid link timestamp.",
        )

    db.cleanup_expired_unclaimed_tokens(
        settings.database_path,
        ttl_seconds=settings.unclaimed_token_ttl_seconds,
    )

    candidates = db.list_unclaimed_tokens(settings.database_path)
    matched: dict[str, Any] | None = None
    for row in candidates:
        if crypto_utils.verify_link_nonce(
            time_value, nonce, row["ring_account_id"], settings.ring_hmac_key
        ):
            matched = row
            break

    if matched is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired Ring linking nonce.",
        )

    account_id = str(matched["ring_account_id"])
    auth = ring_client.auth_for(matched["access_token"], account_id)

    email = matched.get("ring_email")
    if not email:
        try:
            user_payload = await ring_client.get_ring_user(auth, settings)
            _, email = ring_client.extract_user_identity(user_payload)
        except Exception as exc:
            logger.warning("Could not fetch Ring user email during link: %s", exc)

    resolved_email = (email or f"{account_id}@ring.local").lower()
    user = db.get_or_create_user(settings.database_path, resolved_email)
    account_identifier = (
        crypto_utils.mask_email(resolved_email)
        if email
        else account_id
    )

    try:
        await ring_client.complete_app_integration(
            auth=auth,
            account_identifier=account_identifier,
            nonce=nonce,
            settings=settings,
        )
    except Exception as exc:
        logger.error("Failed finalizing Ring app integration: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to finalize integration with Ring API.",
        ) from exc

    claimed = db.put_claimed_token(
        db_path=settings.database_path,
        user_id=user["id"],
        ring_account_id=account_id,
        access_token=matched["access_token"],
        refresh_token=matched["refresh_token"],
        expires_in=int(matched.get("expires_in", ring_client.DEFAULT_EXPIRES_IN)),
        ring_email=resolved_email,
        integration_status="completed",
        created_at=float(matched["created_at"]),
    )
    db.delete_unclaimed_token(settings.database_path, account_id)
    return user, claimed


@app.get("/ring/link", response_class=HTMLResponse)
async def ring_account_link(
    request: Request,
    time: str = Query(...),
    nonce: str = Query(...),
) -> HTMLResponse:
    """Account Link URL: verify freshness & nonce, auto-provision user, set session cookie."""
    settings = get_settings()
    user, claimed = await _finalize_link(time_value=time, nonce=nonce, settings=settings)
    masked = crypto_utils.mask_email(user["email"]) if "@" in user["email"] else claimed["ring_account_id"]

    response = HTMLResponse(
        content=f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Watchtower — Ring Account Linked</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; display: grid; place-items: center; min-height: 100vh; margin: 0; }}
    .box {{ background: #1e293b; padding: 2rem 2.5rem; border-radius: 12px; text-align: center; max-width: 460px; border: 1px solid #334155; }}
    h1 {{ color: #4ade80; margin-top: 0; }}
    a {{ color: #38bdf8; text-decoration: none; font-weight: 600; }}
  </style>
</head>
<body>
  <div class="box">
    <h1>Ring Account Linked</h1>
    <p>Connected Watchtower for <code>{html.escape(masked)}</code>. Your live cameras and motion clip analyzer are ready.</p>
    <p><a href="/">Open Watchtower Dashboard</a></p>
  </div>
</body>
</html>"""
    )
    _set_session_cookie(response, user["id"], settings, request)
    return response


@app.post("/api/link")
async def api_finalize_link(request: Request) -> JSONResponse:
    """Watchtower JSON account-linking finalize endpoint."""
    settings = get_settings()
    body = await request.json()
    time_value = str(body.get("time", ""))
    nonce = str(body.get("nonce", ""))
    if not time_value or not nonce:
        raise HTTPException(status_code=400, detail="link_incomplete")

    user, _ = await _finalize_link(time_value=time_value, nonce=nonce, settings=settings)
    response = JSONResponse({"status": "completed", "email": user["email"]})
    _set_session_cookie(response, user["id"], settings, request)
    return response


# ── Webhook Routes (Watchtower `/webhooks/ring` + `/ring/webhook`) ────────────


@app.get("/webhooks/ring")
@app.get("/ring/webhook")
async def ring_webhook_probe() -> JSONResponse:
    """Ring Developer Portal GET reachability probe for Webhook URL."""
    return JSONResponse({"status": "ok"})


@app.post("/webhooks/ring")
@app.post("/ring/webhook")
async def ring_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> JSONResponse:
    """Webhook URL: verify HMAC-SHA256 X-Signature, dedupe request_id, route Ring events."""
    settings = get_settings()
    raw_body = await request.body()
    signature = request.headers.get("X-Signature")

    if not crypto_utils.verify_webhook_signature(raw_body, signature, settings.ring_hmac_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid signature",
        )

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="invalid payload",
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="invalid payload",
        )

    metadata = worker.extract_event_metadata(payload)
    request_id = metadata["request_id"]
    if request_id and not db.mark_webhook_seen(settings.database_path, request_id):
        logger.info("Duplicate Ring webhook skipped (type=%s)", metadata["event_type"])
        return JSONResponse({"status": "duplicate", "event_id": metadata["event_id"]})

    try:
        # Watchtower lifecycle handling: immediate data deletion when app is removed in Ring.
        if metadata["event_type"] == "app_integration_removed":
            account_id = metadata["ring_account_id"]
            if account_id:
                deleted = db.delete_account_data(
                    settings.database_path, ring_account_id=account_id
                )
                logger.info(
                    "Integration removed for account %s; deleted %d rows",
                    account_id,
                    deleted,
                )
            return JSONResponse({"status": "processed", "event_id": metadata["event_id"]})

        is_new = db.record_event_queued(
            db_path=settings.database_path,
            event_id=metadata["event_id"],
            request_id=request_id,
            ring_account_id=metadata["ring_account_id"],
            device_id=metadata["device_id"],
            event_type=metadata["event_type"],
        )
        if is_new:
            background_tasks.add_task(worker.process_webhook_event, payload, settings)

        return JSONResponse({"status": "accepted", "event_id": metadata["event_id"]})
    except Exception as exc:
        if request_id:
            db.unmark_webhook_seen(settings.database_path, request_id)
        logger.exception("Webhook handling failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="processing failed",
        ) from exc


# ── Watchtower Dashboard, Live WebRTC/WHEP & Clip Analyzer API ───────────────


@app.get("/api/session")
async def api_session(request: Request) -> JSONResponse:
    """Check whether the browser holds a valid signed Watchtower session cookie."""
    settings = get_settings()
    user_id = _require_user(request, settings)
    user = db.get_user_by_id(settings.database_path, user_id)
    claimed = db.get_claimed_token(settings.database_path, user_id)
    return JSONResponse(
        {
            "authenticated": True,
            "linked": claimed is not None,
            "email": user["email"] if user else None,
        }
    )


@app.post("/api/auth/logout")
async def api_logout() -> JSONResponse:
    response = JSONResponse({"status": "signed_out"})
    response.delete_cookie(crypto_utils.SESSION_COOKIE_NAME, path="/")
    return response


@app.get("/api/subscription")
async def api_subscription(request: Request) -> JSONResponse:
    """Return Ring subscription & trial status for the signed-in user."""
    settings = get_settings()
    user_id = _require_user(request, settings)
    try:
        data = await ring_client.with_ring_token(
            user_id, settings, lambda auth: ring_client.list_subscriptions(auth, settings)
        )
        return JSONResponse(data)
    except Exception as exc:
        raise _handle_ring_api_error(exc, "could not load subscription status") from exc


@app.get("/api/devices")
async def api_devices(request: Request) -> JSONResponse:
    """List shared Ring devices with online status, capabilities, and multi-lens info."""
    settings = get_settings()
    user_id = _require_user(request, settings)
    try:
        devices = await ring_client.with_ring_token(
            user_id, settings, lambda auth: ring_client.list_devices(auth, settings)
        )
        return JSONResponse({"devices": devices})
    except Exception as exc:
        raise _handle_ring_api_error(exc, "could not list devices") from exc


@app.post("/api/devices/{device_id}/stream")
async def api_start_stream(
    device_id: str,
    request: Request,
    component_id: Optional[str] = Query(default=None),
) -> PlainTextResponse:
    """WHEP proxy: forward browser SDP offer to Ring and return SDP answer + X-Session-Url."""
    settings = get_settings()
    user_id = _require_user(request, settings)
    offer_sdp = (await request.body()).decode("utf-8")
    try:
        result = await ring_client.with_ring_token(
            user_id,
            settings,
            lambda auth: ring_client.start_whep_session(
                auth, device_id, offer_sdp, settings, component_id=component_id
            ),
        )
        headers: dict[str, str] = {}
        if result.get("session_url"):
            headers["X-Session-Url"] = str(result["session_url"])
        return PlainTextResponse(
            content=result.get("answer_sdp") or "",
            status_code=201,
            media_type="application/sdp",
            headers=headers,
        )
    except Exception as exc:
        raise _handle_ring_api_error(exc, "stream failed") from exc


@app.delete("/api/stream")
async def api_close_stream(request: Request) -> JSONResponse:
    """Close an active Ring WHEP session (validating sessionUrl origin & path first)."""
    settings = get_settings()
    user_id = _require_user(request, settings)
    body = await request.json()
    session_url = body.get("sessionUrl") if isinstance(body, dict) else None
    if not ring_client.is_ring_whep_session_url(session_url, settings):
        raise HTTPException(status_code=400, detail="invalid session")

    try:
        await ring_client.with_ring_token(
            user_id,
            settings,
            lambda auth: ring_client.close_whep_session(auth, session_url, settings),
        )
        return JSONResponse({"status": "closed"})
    except Exception as exc:
        raise _handle_ring_api_error(exc, "could not close session") from exc


@app.get("/api/clips")
async def api_list_clips(request: Request) -> JSONResponse:
    """List recent webhook events, downloaded MP4 clips, and video analysis summaries."""
    settings = get_settings()
    _require_user(request, settings)
    events = db.list_recent_events(settings.database_path, limit=25)
    return JSONResponse({"events": events})


@app.post("/api/devices/{device_id}/download")
async def api_manual_download_clip(device_id: str, request: Request) -> JSONResponse:
    """Manually trigger downloading the latest MP4 clip for a device and running analyze_video."""
    settings = get_settings()
    user_id = _require_user(request, settings)
    event_id = f"manual-{uuid.uuid4().hex[:12]}"
    db.record_event_queued(
        db_path=settings.database_path,
        event_id=event_id,
        device_id=device_id,
        event_type="manual_download",
    )
    try:
        result = await worker.download_and_analyze_clip(
            user_id=user_id,
            device_id=device_id,
            event_id=event_id,
            settings=settings,
        )
        return JSONResponse({"status": "analyzed", **result})
    except Exception as exc:
        db.update_event_status(
            settings.database_path,
            event_id,
            status="failed",
            error_message=str(exc),
        )
        raise _handle_ring_api_error(exc, "clip download failed") from exc


@app.get("/api/clips/{event_id}/video")
async def api_serve_clip_video(event_id: str, request: Request) -> FileResponse:
    """Stream a downloaded MP4 clip from CLOUD_STORAGE_DIR for the authenticated user."""
    settings = get_settings()
    _require_user(request, settings)
    event = db.get_event(settings.database_path, event_id)
    if not event or not event.get("clip_path"):
        raise HTTPException(status_code=404, detail="Clip not found")

    clip_path = Path(event["clip_path"]).resolve()
    storage_root = settings.cloud_storage_dir.resolve()
    if storage_root not in clip_path.parents or not clip_path.is_file():
        raise HTTPException(status_code=404, detail="Clip file missing on disk")

    return FileResponse(path=clip_path, media_type="video/mp4", filename=clip_path.name)


@app.delete("/api/account")
async def api_delete_account(request: Request) -> JSONResponse:
    """In-app data deletion (Ring UX Guide): remove stored tokens/user data and clear cookie."""
    settings = get_settings()
    user_id = _require_user(request, settings)
    db.delete_account_data(settings.database_path, user_id=user_id)
    response = JSONResponse({"status": "deleted"})
    response.delete_cookie(crypto_utils.SESSION_COOKIE_NAME, path="/")
    return response


if __name__ == "__main__":
    import uvicorn

    cfg = get_settings()
    uvicorn.run("main:app", host="127.0.0.1", port=cfg.port)
