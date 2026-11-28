"""Watchtower-compatible cryptographic helpers for Ring linking, webhooks, Hardware_Id, and sessions."""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
import uuid

from config import Settings

# Fixed namespace matching Watchtower's deterministic RFC 9562/4122 UUID v5 Hardware_Id.
_HARDWARE_ID_NAMESPACE = uuid.UUID("6f1d2b3c-8a47-4e2b-9c1d-5e7a0b3f4c21")
_SESSION_KEY_LABEL = b"watchtower-session-key-v1"
_MIN_SESSION_SECRET_LENGTH = 32
SESSION_COOKIE_NAME = "watchtower_session"
SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000


def compute_nonce(time_ms: str | int, account_id: str | None, signing_key: str) -> str:
    """Compute Ring's account-linking nonce: Base64URL(HMAC-SHA256(key, '<time_ms>:<account_id>'))."""
    message = f"{time_ms}:{account_id}" if account_id else str(time_ms)
    digest = hmac.new(
        signing_key.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def nonce_equals(a: str, b: str) -> bool:
    """Constant-time comparison of two nonce strings."""
    if not a or not b:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def verify_link_nonce(
    time_value: str,
    nonce: str,
    account_id: str | None,
    signing_key: str,
) -> bool:
    """Verify incoming Ring link nonce using constant-time comparison."""
    if not time_value or not nonce or not signing_key:
        return False
    expected = compute_nonce(time_value, account_id, signing_key)
    return nonce_equals(expected, nonce)


def is_fresh_link_time(time_value: str, max_age_seconds: int = 600, now_ms: float | None = None) -> bool:
    """Validate Ring's epoch-millisecond link `time` (not in future, <= 10 min old)."""
    try:
        link_ms = float(time_value)
    except (TypeError, ValueError):
        return False

    current_ms = now_ms if now_ms is not None else time.time() * 1000.0
    delta_seconds = (current_ms - link_ms) / 1000.0
    # Allow slight negative skew (-5s) in case of minor clock drift between Ring and Pi.
    return -5.0 <= delta_seconds <= float(max_age_seconds)


def compute_webhook_signature(raw_body: bytes, signing_key: str) -> str:
    """Compute Ring webhook X-Signature (`sha256=<lowercase-hex>`)."""
    hex_digest = hmac.new(
        signing_key.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest().lower()
    return f"sha256={hex_digest}"


def verify_webhook_signature(
    raw_body: bytes,
    received_signature: str | None,
    signing_key: str,
) -> bool:
    """Verify Ring's X-Signature header over raw bytes using constant-time comparison."""
    if not received_signature or not signing_key:
        return False
    expected = compute_webhook_signature(raw_body, signing_key)
    return hmac.compare_digest(expected.encode("utf-8"), received_signature.strip().lower().encode("utf-8"))


def hardware_id_for(name: str) -> str:
    """Deterministic RFC 9562/4122 UUID v5 for Ring's required `Hardware_Id` header."""
    return str(uuid.uuid5(_HARDWARE_ID_NAMESPACE, str(name)))


def mask_email(email: str) -> str:
    """Mask an email for Ring's `account_identifier` (`user@example.com` -> `u***r@example.com`)."""
    at = email.rfind("@")
    if at < 1:
        return "***"
    local = email[:at]
    domain = email[at + 1 :]
    masked_local = f"{local[0]}***" if len(local) <= 2 else f"{local[0]}***{local[-1]}"
    return f"{masked_local}@{domain}"


def _derive_session_key(settings: Settings) -> bytes:
    if settings.session_secret:
        if len(settings.session_secret) < _MIN_SESSION_SECRET_LENGTH:
            raise ValueError(
                f"SESSION_SECRET must be at least {_MIN_SESSION_SECRET_LENGTH} characters."
            )
        return settings.session_secret.encode("utf-8")

    if settings.ring_client_secret:
        return hmac.new(
            settings.ring_client_secret.encode("utf-8"),
            _SESSION_KEY_LABEL,
            hashlib.sha256,
        ).digest()

    if settings.ring_hmac_key:
        return hmac.new(
            settings.ring_hmac_key.encode("utf-8"),
            _SESSION_KEY_LABEL,
            hashlib.sha256,
        ).digest()

    raise ValueError("Missing RING_CLIENT_SECRET or SESSION_SECRET for session signing.")


def sign_session(user_id: str, settings: Settings, ttl_ms: int = SESSION_TTL_MS) -> str:
    """Sign a stateless Watchtower session cookie (`<user_id>.<expires_at_ms>.<sig>`)."""
    expires_at_ms = int(time.time() * 1000) + ttl_ms
    payload = f"{user_id}.{expires_at_ms}"
    sig_bytes = hmac.new(
        _derive_session_key(settings),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    sig = base64.urlsafe_b64encode(sig_bytes).decode("ascii").rstrip("=")
    return f"{payload}.{sig}"


def verify_session(token: str | None, settings: Settings) -> str | None:
    """Verify a signed session cookie in constant time. Returns user_id if valid, else None."""
    if not token or not isinstance(token, str):
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    user_id, expires_at_str, sig = parts
    if not user_id or not expires_at_str or not sig:
        return None

    payload = f"{user_id}.{expires_at_str}"
    try:
        key = _derive_session_key(settings)
    except ValueError:
        return None

    expected_bytes = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).digest()
    expected_sig = base64.urlsafe_b64encode(expected_bytes).decode("ascii").rstrip("=")
    if not hmac.compare_digest(sig.encode("utf-8"), expected_sig.encode("utf-8")):
        return None

    try:
        expires_at_ms = int(expires_at_str)
    except ValueError:
        return None

    if time.time() * 1000 > expires_at_ms:
        return None
    return user_id
