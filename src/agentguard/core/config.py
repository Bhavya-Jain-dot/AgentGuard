"""Application settings loaded from environment variables."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Validated runtime configuration. Secrets must be supplied by the environment."""

    model_config = SettingsConfigDict(env_prefix="AGENTGUARD_", env_file=".env", extra="ignore")

    environment: str = "development"
    database_url: str = "sqlite:///./agentguard.db"
    jwt_secret: str = Field(default="development-only-change-this-secret", min_length=24)
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = Field(default=60, ge=1, le=1440)
    default_mode: str = "enforce"
    policy_path: Path = Path("agentguard.yaml")
    cors_origins: str = "http://localhost:5173"
    admin_email: str = "admin@example.com"
    admin_password: str = "change-me-now"
    llm_provider: str = "mock"
    openai_api_key: str = ""
    gemini_api_key: str = ""
    audit_hmac_key: str = ""
    max_request_bytes: int = Field(default=1_000_000, ge=1024)
    rate_limit_per_minute: int = Field(default=60, ge=1)

    @property
    def cors_origin_list(self) -> list[str]:
        """Return configured CORS origins."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
