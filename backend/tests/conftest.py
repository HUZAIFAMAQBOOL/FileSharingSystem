"""Shared pytest fixtures for isolated DB, session cache, and rate-limiter tests."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings
from app.database import build_engine, get_db, init_db
from app.main import app
from app.services.rate_limit import limiter
from app.services.session_store import session_key_store


@pytest.fixture
def db_session(tmp_path: Path) -> Generator[Session, None, None]:
    db_file = tmp_path / "test.db"
    engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture
def client(db_session: Session, tmp_path: Path) -> Generator[TestClient, None, None]:
    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    original_storage = settings.storage_dir
    settings.storage_dir = tmp_path / "storage"
    settings.storage_dir.mkdir(parents=True, exist_ok=True)

    app.dependency_overrides[get_db] = _override_get_db
    session_key_store.clear()
    limiter._storage.reset()

    with TestClient(app, base_url="https://testserver") as test_client:
        yield test_client

    app.dependency_overrides.clear()
    session_key_store.clear()
    limiter._storage.reset()
    settings.storage_dir = original_storage
