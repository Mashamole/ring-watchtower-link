"""Watchtower-compatible Ring Partner API client + recorded MP4 clip downloader."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import re
import time
from typing import Any, Awaitable, Callable, TypeVar
from urllib.parse import quote, urlparse

import httpx

from config import Settings
import crypto_utils
import db

logger = logging.getLogger(__name__)

T = TypeVar("T")

DEFAULT_EXPIRES_IN = 14400  # 4 hours, Ring's default
REFRESH_BUFFER_SECONDS = 300  # refresh 5 minutes before expiry

_WHEP_SESSION_PATH_RE = re.compile(
    r"^/v1/devices/[^/]+/media/streaming/whep/sessions/[^/]+$"
)

# Per-user async lock to serialize refresh calls within this process.
_refresh_locks: dict[str, asyncio.Lock] = {}


def _get_refresh_lock(user_id: str) -> asyncio.Lock:
    lock = _refresh_locks.get(user_id)
    if lock is None:
        lock = asyncio.Lock()
        _refresh_locks[user_id] = lock
    return lock


@dataclass(frozen=True)
class RingAuth:
    """User-scoped auth context carrying Bearer token and deterministic Hardware_Id."""

    access_token: str
    hardware_id: str
    account_id: str | None = None


class RelinkRequiredError(Exception):
    """Raised when the Ring token is missing, revoked, or rejected after refresh."""

    code = "relink_required"


class RingAPIError(Exception):
    """Represents a non-2xx Ring API response with status and optional Retry-After."""

    def __init__(self, message: str, status: int, retry_after: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


def auth_for(access_token: str, account_id: str) -> RingAuth:
    return RingAuth(
        access_token=access_token,
        hardware_id=crypto_utils.hardware_id_for(f"account:{account_id}"),
        account_id=account_id,
    )


def app_hardware_id(client_id: str) -> str:
    return crypto_utils.hardware_id_for(f"app:{client_id}")


def ring_headers(
    settings: Settings,
    *,
    hardware_id: str,
    access_token: str | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build required Ring headers (User-Agent + Hardware_Id) to pass Ring WAF checks."""
    headers = {
        "User-Agent": settings.user_agent,
        "Hardware_Id": hardware_id,
    }
    if access_token:
        headers["Authorization"] = f"Bearer {access_token}"
    if extra:
        headers.update(extra)
    return headers


def _raise_ring_error(label: str, res: httpx.Response) -> None:
    retry_after = res.headers.get("Retry-After")
    raise RingAPIError(
        f"{label} failed: {res.status_code} {res.text}",
        status=res.status_code,
        retry_after=retry_after,
    )


# ── OAuth Token Exchange & Refresh ───────────────────────────────────────────


async def exchange_authorization_code(
    code: str,
    settings: Settings,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Exchange a Ring authorization code for access and refresh tokens."""
    payload = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": settings.ring_client_id,
        "client_secret": settings.ring_client_secret,
    }
    headers = ring_headers(
        settings,
        hardware_id=app_hardware_id(settings.ring_client_id),
        extra={"Content-Type": "application/x-www-form-urlencoded"},
    )
    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=20.0)
    try:
        res = await http_client.post(settings.ring_oauth_url, data=payload, headers=headers)
        if not res.is_success:
            _raise_ring_error("Token exchange", res)
        return res.json()
    finally:
        if owns_client:
            await http_client.aclose()


async def refresh_access_token(
    refresh_token: str,
    account_id: str,
    settings: Settings,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Use a refresh token to obtain a new access/refresh token pair."""
    payload = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": settings.ring_client_id,
        "client_secret": settings.ring_client_secret,
    }
    headers = ring_headers(
        settings,
        hardware_id=crypto_utils.hardware_id_for(f"account:{account_id}"),
        extra={"Content-Type": "application/x-www-form-urlencoded"},
    )
    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=20.0)
    try:
        res = await http_client.post(settings.ring_oauth_url, data=payload, headers=headers)
        if res.status_code in (400, 401):
            logger.warning("Ring rejected refresh token (status=%s)", res.status_code)
            raise RelinkRequiredError(f"Token refresh rejected: {res.status_code}")
        if not res.is_success:
            _raise_ring_error("Token refresh", res)
        return res.json()
    finally:
        if owns_client:
            await http_client.aclose()


def _needs_refresh(record: dict[str, Any], rejected_access_token: str | None = None) -> bool:
    expires_in = float(record.get("expires_in") or DEFAULT_EXPIRES_IN)
    age_seconds = time.time() - float(record["created_at"])
    near_expiry = age_seconds >= expires_in - REFRESH_BUFFER_SECONDS
    token_rejected = rejected_access_token is not None and record["access_token"] == rejected_access_token
    return near_expiry or token_rejected


async def get_valid_token(
    user_id: str,
    settings: Settings,
    *,
    rejected_access_token: str | None = None,
) -> RingAuth:
    """Return a valid RingAuth for user_id, refreshing safely under a per-user lock."""
    record = db.get_claimed_token(settings.database_path, user_id)
    if not record:
        raise RelinkRequiredError("No linked Ring token for this user")

    if not _needs_refresh(record, rejected_access_token):
        return auth_for(record["access_token"], record["ring_account_id"])

    lock = _get_refresh_lock(user_id)
    async with lock:
        record = db.get_claimed_token(settings.database_path, user_id)
        if not record:
            raise RelinkRequiredError("No linked Ring token for this user")
        if not _needs_refresh(record, rejected_access_token):
            return auth_for(record["access_token"], record["ring_account_id"])

        refreshed = await refresh_access_token(
            record["refresh_token"],
            record["ring_account_id"],
            settings,
        )
        new_access = refreshed["access_token"]
        new_refresh = refreshed.get("refresh_token") or record["refresh_token"]
        expires_in = int(refreshed.get("expires_in") or DEFAULT_EXPIRES_IN)

        saved = db.replace_claimed_token(
            settings.database_path,
            user_id=user_id,
            access_token=new_access,
            refresh_token=new_refresh,
            expires_in=expires_in,
            expected_refresh_token=record["refresh_token"],
        )
        if saved:
            return auth_for(new_access, record["ring_account_id"])

        latest = db.get_claimed_token(settings.database_path, user_id)
        if not latest:
            raise RelinkRequiredError("No linked Ring token for this user")
        return auth_for(latest["access_token"], latest["ring_account_id"])


async def with_ring_token(
    user_id: str,
    settings: Settings,
    call: Callable[[RingAuth], Awaitable[T]],
) -> T:
    """Execute a Ring API call, refreshing and retrying once on 401 (Watchtower pattern)."""
    auth = await get_valid_token(user_id, settings)
    try:
        return await call(auth)
    except RingAPIError as exc:
        if exc.status != 401:
            raise
        logger.info("Ring rejected access token (401); refreshing once and retrying")
        fresh = await get_valid_token(
            user_id,
            settings,
            rejected_access_token=auth.access_token,
        )
        try:
            return await call(fresh)
        except RingAPIError as retry_exc:
            if retry_exc.status == 401:
                raise RelinkRequiredError("Ring rejected a freshly refreshed token") from retry_exc
            raise


# ── Ring User, App Integration, Subscriptions, Devices & WHEP ────────────────


async def get_ring_user(
    access_token_or_auth: str | RingAuth,
    settings: Settings,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """GET /v1/users/me — returns Ring account id and profile attributes."""
    if isinstance(access_token_or_auth, str):
        headers = ring_headers(
            settings,
            hardware_id=app_hardware_id(settings.ring_client_id),
            access_token=access_token_or_auth,
        )
    else:
        headers = ring_headers(
            settings,
            hardware_id=access_token_or_auth.hardware_id,
            access_token=access_token_or_auth.access_token,
        )

    url = f"{settings.ring_api_base_url}/v1/users/me"
    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=15.0)
    try:
        res = await http_client.get(url, headers=headers)
        if not res.is_success:
            _raise_ring_error("users/me", res)
        return res.json()
    finally:
        if owns_client:
            await http_client.aclose()


def extract_user_identity(user_payload: dict[str, Any]) -> tuple[str | None, str | None]:
    """Extract (account_id, email) from Ring's /v1/users/me JSON:API payload."""
    if not isinstance(user_payload, dict):
        return None, None
    data = user_payload.get("data")
    if isinstance(data, dict):
        attrs = data.get("attributes") or {}
        account_id = data.get("id") or attrs.get("account_id")
        email = attrs.get("email")
        return (str(account_id) if account_id else None), (str(email) if email else None)
    account_id = user_payload.get("account_id") or user_payload.get("id")
    email = user_payload.get("email")
    return (str(account_id) if account_id else None), (str(email) if email else None)


async def complete_app_integration(
    auth: RingAuth,
    account_identifier: str,
    nonce: str,
    settings: Settings,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Finalize one-way linking: POST (nonce verify -> awaiting) then PATCH (status=completed)."""
    url = f"{settings.ring_api_base_url}/v1/accounts/me/app-integrations"
    headers = ring_headers(
        settings,
        hardware_id=auth.hardware_id,
        access_token=auth.access_token,
        extra={"Content-Type": "application/json"},
    )
    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=20.0)
    try:
        post_res = await http_client.post(
            url,
            json={"account_identifier": account_identifier, "nonce": nonce},
            headers=headers,
        )
        if not post_res.is_success:
            _raise_ring_error("app-integrations POST", post_res)

        patch_res = await http_client.patch(
            url,
            json={"account_identifier": account_identifier, "status": "completed"},
            headers=headers,
        )
        if not patch_res.is_success:
            _raise_ring_error("app-integrations PATCH", patch_res)

        return patch_res.json() if patch_res.text else {}
    finally:
        if owns_client:
            await http_client.aclose()


async def list_subscriptions(
    auth: RingAuth,
    settings: Settings,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """GET /v1/accounts/me/subscriptions — summarize paid plans and trials."""
    url = f"{settings.ring_api_base_url}/v1/accounts/me/subscriptions"
    headers = ring_headers(settings, hardware_id=auth.hardware_id, access_token=auth.access_token)
    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=15.0)
    try:
        res = await http_client.get(url, headers=headers)
        if not res.is_success:
            _raise_ring_error("subscriptions", res)
        body = res.json()
    finally:
        if owns_client:
            await http_client.aclose()

    records = []
    for item in body.get("data") or []:
        attrs = item.get("attributes") or {}
        rels = item.get("relationships") or {}
        records.append(
            {
                "id": item.get("id"),
                "type": attrs.get("sub_type"),
                "status": attrs.get("status"),
                "plan_id": attrs.get("plan_id"),
                "expires_at": attrs.get("expires_at"),
                "created_at": attrs.get("created_at"),
                "device_count": len((rels.get("devices") or {}).get("data") or []),
                "location_count": len((rels.get("locations") or {}).get("data") or []),
            }
        )

    active_paid = sum(1 for r in records if r["type"] == "paid" and r["status"] == "active")
    active_trials = sum(1 for r in records if r["type"] == "trial" and r["status"] == "active")
    return {
        "records": records,
        "active_paid": active_paid,
        "active_trials": active_trials,
        "total": len(records),
    }


async def list_devices(
    auth: RingAuth,
    settings: Settings,
    client: httpx.AsyncClient | None = None,
) -> list[dict[str, Any]]:
    """GET /v1/devices?include=status,capabilities and flatten JSON:API compound payload."""
    url = f"{settings.ring_api_base_url}/v1/devices?include=status,capabilities"
    headers = ring_headers(settings, hardware_id=auth.hardware_id, access_token=auth.access_token)
    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=15.0)
    try:
        res = await http_client.get(url, headers=headers)
        if not res.is_success:
            _raise_ring_error("devices", res)
        body = res.json()
    finally:
        if owns_client:
            await http_client.aclose()

    included: dict[str, dict[str, Any]] = {}
    for item in body.get("included") or []:
        included[f"{item.get('type')}:{item.get('id')}"] = item.get("attributes") or {}

    devices = []
    for dev in body.get("data") or []:
        rels = dev.get("relationships") or {}
        status_ref = (rels.get("status") or {}).get("data")
        caps_ref = (rels.get("capabilities") or {}).get("data")
        status_attrs = included.get(f"{status_ref['type']}:{status_ref['id']}", {}) if status_ref else {}
        caps_attrs = included.get(f"{caps_ref['type']}:{caps_ref['id']}", {}) if caps_ref else {}
        video_caps = caps_attrs.get("video") or {}
        comp_items = (caps_attrs.get("components") or {}).get("items")

        components = None
        if isinstance(comp_items, list) and len(comp_items) > 1:
            components = [
                {
                    "component_id": c.get("component_id"),
                    "name": c.get("component_name") or f"View {idx + 1}",
                }
                for idx, c in enumerate(comp_items)
            ]

        attrs = dev.get("attributes") or {}
        devices.append(
            {
                "id": dev.get("id"),
                "name": attrs.get("name") or "Camera",
                "image_url": attrs.get("image_url"),
                "online": status_attrs.get("online"),
                "codecs": video_caps.get("codecs") or [],
                "max_resolution": video_caps.get("max_resolution"),
                "components": components,
                "is_multi_camera": bool(components),
            }
        )
    return devices


async def start_whep_session(
    auth: RingAuth,
    device_id: str,
    offer_sdp: str,
    settings: Settings,
    component_id: str | int | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, str | None]:
    """Open a WebRTC WHEP live stream session for a Ring device."""
    url = f"{settings.ring_api_base_url}/v1/devices/{quote(device_id, safe='')}/media/streaming/whep/sessions"
    if component_id is not None and component_id != "":
        url += f"?component_id={quote(str(component_id), safe='')}"

    headers = ring_headers(
        settings,
        hardware_id=auth.hardware_id,
        access_token=auth.access_token,
        extra={"Content-Type": "application/sdp"},
    )
    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=20.0)
    try:
        res = await http_client.post(url, content=offer_sdp, headers=headers)
        if res.status_code != 201:
            _raise_ring_error("WHEP session", res)
        return {
            "answer_sdp": res.text,
            "session_url": res.headers.get("Location"),
        }
    finally:
        if owns_client:
            await http_client.aclose()


def is_ring_whep_session_url(session_url: str | None, settings: Settings) -> bool:
    """Validate that a teardown URL belongs strictly to Ring's WHEP session endpoint."""
    if not isinstance(session_url, str) or not session_url:
        return False
    try:
        parsed = urlparse(session_url)
        expected = urlparse(settings.ring_api_base_url)
    except ValueError:
        return False

    origin_matches = (parsed.scheme, parsed.netloc) == (expected.scheme, expected.netloc)
    return (
        origin_matches
        and not parsed.username
        and not parsed.password
        and not parsed.fragment
        and bool(_WHEP_SESSION_PATH_RE.match(parsed.path))
    )


async def close_whep_session(
    auth: RingAuth,
    session_url: str,
    settings: Settings,
    client: httpx.AsyncClient | None = None,
) -> int:
    """Close a WHEP live stream session so battery cameras stop streaming."""
    if not is_ring_whep_session_url(session_url, settings):
        raise ValueError("Refusing to close a non-Ring WHEP session URL.")

    headers = ring_headers(settings, hardware_id=auth.hardware_id, access_token=auth.access_token)
    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=15.0)
    try:
        res = await http_client.delete(session_url, headers=headers)
        if not res.is_success and res.status_code != 404:
            _raise_ring_error("WHEP session close", res)
        return res.status_code
    finally:
        if owns_client:
            await http_client.aclose()


# ── Recorded MP4 Clip Downloader ─────────────────────────────────────────────


def _sanitize_filename_part(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_") or "unknown"


def _resolve_clip_window(
    event_timestamp: str | None,
    start_time: str | None,
    end_time: str | None,
) -> tuple[str, str]:
    if start_time and end_time:
        return start_time, end_time

    anchor: datetime
    if event_timestamp:
        try:
            normalized = event_timestamp.replace("Z", "+00:00")
            anchor = datetime.fromisoformat(normalized)
            if anchor.tzinfo is None:
                anchor = anchor.replace(tzinfo=timezone.utc)
        except ValueError:
            try:
                epoch = float(event_timestamp)
                if epoch > 1e12:
                    epoch /= 1000.0
                anchor = datetime.fromtimestamp(epoch, tz=timezone.utc)
            except ValueError:
                anchor = datetime.now(timezone.utc)
    else:
        anchor = datetime.now(timezone.utc)

    start_dt = anchor - timedelta(seconds=5)
    end_dt = anchor + timedelta(seconds=30)
    return (
        start_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        end_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


async def download_media_clip(
    auth: RingAuth,
    device_id: str,
    event_id: str,
    dest_dir: Path,
    settings: Settings,
    event_timestamp: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    clip_url: str | None = None,
    client: httpx.AsyncClient | None = None,
) -> Path:
    """Download an MP4 clip from Ring Media Clips API and atomically write it to dest_dir."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    ts_label = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = (
        f"{ts_label}_{_sanitize_filename_part(device_id)}_"
        f"{_sanitize_filename_part(event_id)}.mp4"
    )
    final_path = dest_dir / filename
    temp_path = dest_dir / f".{filename}.part"

    owns_client = client is None
    http_client = client or httpx.AsyncClient(timeout=60.0)
    try:
        if clip_url:
            headers = ring_headers(
                settings,
                hardware_id=auth.hardware_id,
                access_token=auth.access_token,
            )
            request_ctx = http_client.stream("GET", clip_url, headers=headers)
        else:
            win_start, win_end = _resolve_clip_window(event_timestamp, start_time, end_time)
            url = (
                f"{settings.ring_api_base_url}/v1/devices/"
                f"{quote(device_id, safe='')}/media/video/download"
            )
            headers = ring_headers(
                settings,
                hardware_id=auth.hardware_id,
                access_token=auth.access_token,
                extra={"Content-Type": "application/json", "Accept": "video/mp4"},
            )
            request_ctx = http_client.stream(
                "POST",
                url,
                json={"start_time": win_start, "end_time": win_end},
                headers=headers,
            )

        async with request_ctx as res:
            if not res.is_success:
                await res.aread()
                _raise_ring_error("Media clip download", res)
            with open(temp_path, "wb") as fh:
                async for chunk in res.aiter_bytes(chunk_size=65536):
                    if chunk:
                        fh.write(chunk)

        os.replace(temp_path, final_path)
        return final_path
    except Exception:
        if temp_path.exists():
            temp_path.unlink(missing_ok=True)
        raise
    finally:
        if owns_client:
            await http_client.aclose()
