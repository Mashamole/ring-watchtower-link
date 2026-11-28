"""Background worker pipeline for Ring webhook ingestion, clip download, and analysis."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any
import uuid

from config import Settings, get_settings
import db
import ring_client

logger = logging.getLogger(__name__)

_VIDEO_EVENT_TYPES = {
    "motion",
    "motion_detected",
    "ding",
    "button_press",
    "doorbell",
    "ring",
    "video_available",
    "clip_available",
    "media_available",
}


def analyze_video(filepath: str) -> str:
    """Analyze a downloaded MP4 clip.

    TODO: Plug in custom video analysis logic here (e.g., object/person detection,
    VLM/Gemini frame analysis, alerting, or metadata extraction).
    Return a short summary string (or None) to display on the dashboard.
    """
    clip = Path(filepath)
    size_bytes = clip.stat().st_size if clip.exists() else 0
    logger.info("TODO analyze_video stub invoked for %s (%d bytes)", filepath, size_bytes)
    return f"Clip saved ({size_bytes} bytes); analysis stub pending implementation."


def extract_event_metadata(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize Ring Partner API webhook payloads (JSON:API Watchtower shape or flat JSON)."""
    meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    attrs = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}

    request_id = meta.get("request_id") or payload.get("request_id")
    event_id = (
        payload.get("event_id")
        or payload.get("id")
        or data.get("id")
        or attrs.get("event_id")
        or request_id
        or str(uuid.uuid4())
    )

    event_type = (
        data.get("type")
        or payload.get("event_type")
        or payload.get("type")
        or attrs.get("event_type")
        or attrs.get("kind")
        or "unknown"
    )

    device_id = (
        attrs.get("source")
        or payload.get("device_id")
        or attrs.get("device_id")
        or attrs.get("source_id")
    )
    if not device_id and isinstance(data.get("relationships"), dict):
        device_rel = data["relationships"].get("device", {})
        if isinstance(device_rel, dict) and isinstance(device_rel.get("data"), dict):
            device_id = device_rel["data"].get("id")

    account_id = (
        meta.get("account_id")
        or payload.get("account_id")
        or attrs.get("account_id")
    )

    timestamp = (
        attrs.get("timestamp")
        or attrs.get("occurred_at")
        or attrs.get("created_at")
        or payload.get("timestamp")
        or payload.get("created_at")
    )

    return {
        "event_id": str(event_id),
        "request_id": str(request_id) if request_id else None,
        "ring_account_id": str(account_id) if account_id else None,
        "event_type": str(event_type).lower(),
        "device_id": str(device_id) if device_id else None,
        "timestamp": str(timestamp) if timestamp is not None else None,
        "start_time": payload.get("start_time") or attrs.get("start_time"),
        "end_time": payload.get("end_time") or attrs.get("end_time"),
        "clip_url": payload.get("clip_url") or attrs.get("clip_url"),
    }


def is_media_event(event_type: str, metadata: dict[str, Any]) -> bool:
    """Return True if the webhook event corresponds to recorded camera/doorbell video."""
    if metadata.get("clip_url"):
        return True
    if not metadata.get("device_id"):
        return False
    if event_type in _VIDEO_EVENT_TYPES:
        return True
    return any(keyword in event_type for keyword in ("motion", "ding", "button_press", "doorbell", "video", "clip"))


def _resolve_user_id_for_event(db_path: Path, ring_account_id: str | None) -> str:
    if ring_account_id:
        matches = db.find_claimed_tokens_by_account_id(db_path, ring_account_id)
        if matches:
            return str(matches[0]["user_id"])
    latest = db.get_latest_claimed_token(db_path)
    if latest:
        return str(latest["user_id"])
    raise RuntimeError("No linked Ring account found to download media clip.")


async def download_and_analyze_clip(
    *,
    user_id: str,
    device_id: str,
    event_id: str,
    settings: Settings,
    event_timestamp: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    clip_url: str | None = None,
) -> dict[str, Any]:
    """Download an MP4 clip using Watchtower's token-refresh wrapper and run analyze_video."""
    clip_path = await ring_client.with_ring_token(
        user_id,
        settings,
        lambda auth: ring_client.download_media_clip(
            auth=auth,
            device_id=device_id,
            event_id=event_id,
            dest_dir=settings.cloud_storage_dir,
            settings=settings,
            event_timestamp=event_timestamp,
            start_time=start_time,
            end_time=end_time,
            clip_url=clip_url,
        ),
    )

    db.update_event_status(
        settings.database_path,
        event_id,
        status="downloaded",
        clip_path=str(clip_path),
    )

    result = await asyncio.to_thread(analyze_video, str(clip_path))
    if isinstance(result, dict):
        summary = json.dumps(result)
    elif result is not None:
        summary = str(result)
    else:
        summary = None

    db.update_event_status(
        settings.database_path,
        event_id,
        status="analyzed",
        clip_path=str(clip_path),
        analysis_summary=summary,
    )
    return {"event_id": event_id, "clip_path": str(clip_path), "analysis_summary": summary}


async def process_webhook_event(
    payload: dict[str, Any],
    settings: Settings | None = None,
) -> None:
    """Download the Ring MP4 clip for a webhook event and invoke video analysis."""
    cfg = settings or get_settings()
    metadata = extract_event_metadata(payload)
    event_id = metadata["event_id"]
    event_type = metadata["event_type"]
    device_id = metadata["device_id"]

    if not is_media_event(event_type, metadata):
        logger.info("Non-media Ring event %s logged (type=%s)", event_id, event_type)
        db.update_event_status(cfg.database_path, event_id, status="skipped")
        return

    try:
        user_id = _resolve_user_id_for_event(cfg.database_path, metadata["ring_account_id"])
        result = await download_and_analyze_clip(
            user_id=user_id,
            device_id=device_id or "unknown-device",
            event_id=event_id,
            settings=cfg,
            event_timestamp=metadata["timestamp"],
            start_time=metadata["start_time"],
            end_time=metadata["end_time"],
            clip_url=metadata["clip_url"],
        )
        logger.info("Completed processing for event %s -> %s", event_id, result["clip_path"])
    except Exception as exc:
        logger.exception("Failed processing Ring webhook event %s", event_id)
        db.update_event_status(
            cfg.database_path,
            event_id,
            status="failed",
            error_message=str(exc),
        )
