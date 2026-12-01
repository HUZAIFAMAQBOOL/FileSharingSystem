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

    jwt_secret_key: str = "dev-only-change-before-running"
    jwt_expire_minutes: int = 60
    cookie_secure: bool = True
    max_upload_mb: int = 50

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
