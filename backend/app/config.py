"""Application configuration with cross-platform path support."""

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    app_name: str = "Secure File Sharing System"
    app_version: str = "0.1.0"
    app_env: str = "development"
    app_host: str = "127.0.0.1"
    app_port: int = 8000

    database_url: str = f"sqlite:///{(BACKEND_DIR / 'app.db').as_posix()}"
    storage_dir: Path = BACKEND_DIR / "storage"

    jwt_secret_key: str = "dev-only-local-secret-change-in-env-at-least-32-bytes"
    jwt_expire_minutes: int = 60
    cookie_secure: bool = True
    max_upload_mb: int = 50

    lockout_max_attempts: int = 5
    lockout_minutes: int = 15
    rate_limit_enabled: bool = True
    rate_limit_auth: str = "10/minute"
    rate_limit_default: str = "120/minute"

    # Optional startup Admin seeding (disabled unless all three are set in env)
    admin_username: str | None = None
    admin_email: str | None = None
    admin_password: str | None = None

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
