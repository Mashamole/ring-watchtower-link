"""Application configuration loaded from environment variables and .env."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    """Runtime configuration for the Watchtower Ring Video Analyzer service."""

    ring_client_id: str
    ring_client_secret: str
    ring_hmac_key: str
    cloud_storage_dir: Path
    port: int
    database_path: Path
    ring_oauth_url: str
    ring_api_base_url: str
    unclaimed_token_ttl_seconds: int
    link_max_age_seconds: int
    app_name: str
    app_version: str
    session_secret: str

    @property
    def user_agent(self) -> str:
        """Watchtower-compatible User-Agent header (`AppName/version`)."""
        return f"{self.app_name}/{self.app_version}"


def get_settings() -> Settings:
    """Load current settings from environment variables."""
    hmac_key = os.getenv("RING_HMAC_SIGNING_KEY") or os.getenv("RING_HMAC_KEY", "")
    return Settings(
        ring_client_id=os.getenv("RING_CLIENT_ID", ""),
        ring_client_secret=os.getenv("RING_CLIENT_SECRET", ""),
        ring_hmac_key=hmac_key,
        cloud_storage_dir=Path(os.getenv("CLOUD_STORAGE_DIR", "./clips")),
        port=int(os.getenv("PORT", "8080")),
        database_path=Path(os.getenv("DATABASE_PATH", "./ring_analyzer.db")),
        ring_oauth_url=os.getenv("RING_OAUTH_URL", "https://oauth.ring.com/oauth/token"),
        ring_api_base_url=os.getenv("RING_API_BASE_URL", "https://api.amazonvision.com").rstrip("/"),
        unclaimed_token_ttl_seconds=int(os.getenv("UNCLAIMED_TOKEN_TTL_SECONDS", "900")),
        link_max_age_seconds=int(os.getenv("LINK_MAX_AGE_SECONDS", "600")),
        app_name=os.getenv("APP_NAME", "WatchtowerAnalyzer"),
        app_version=os.getenv("APP_VERSION", "1.1.0"),
        session_secret=os.getenv("SESSION_SECRET", ""),
    )
