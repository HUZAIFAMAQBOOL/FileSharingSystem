# Changelog

Newest first. Every version has a matching git tag (`vX.Y.Z`). To go back: `git checkout vX.Y.Z` (view only) or `git revert <commit>` (undo a change).

## v0.2.0 - 2026-12-01
- Completed Step 2 (DB and crypto module).
- Implemented SQLAlchemy 2.x database layer (`PRAGMA foreign_keys=ON`, `init_db`, `get_db`) and ORM models (`User`, `UserRole`, `File`, `FileKey`, `AuditLog`) wired into FastAPI lifespan.
- Implemented cryptographic package: `AES-256-GCM` + `SHA-256` (`symmetric.py`), `scrypt` KDF (`kdf.py`), `RSA-2048` keypair generation, password-encrypted private keys, `OAEP-SHA256` key wrapping, `PSS-SHA256` signing/verification (`asymmetric.py`), and canonical SHA-256 audit log hash-chaining (`audit.py`).
- Added comprehensive pytest suite (`test_crypto.py`, `test_models.py`); all 11 tests pass.
- Files touched: `backend/app/database.py`, `backend/app/main.py`, `backend/app/models/*`, `backend/app/crypto/*`, `backend/tests/test_crypto.py`, `backend/tests/test_models.py`, `PROJECT_STATE.md`, `CHANGES.md`.
- Revert: `git checkout v0.1.0`

## v0.1.0 - 2026-12-01
- Completed Step 1 (Project setup) and locked in finalized architecture decisions (same Wi-Fi/LAN over local HTTPS, Vite `/api` proxy, server-side in-memory session key cache, RSA-PSS signatures, Linux + Windows/PowerShell compatibility).
- Created project scaffolding: `.gitignore`, `scripts/generate_cert.py`, `certs/`, `backend/` (FastAPI app, config, `/api/health`, security headers middleware, package placeholders, `requirements.txt`, `pytest.ini`, `tests/test_health.py`, `storage/`), and `frontend/` (React 19 + Vite 6 + Tailwind CSS v4, `/api` HTTPS proxy, health status page).
- Verified Python 3.14.4 compatibility for all backend dependencies, `pytest` passes, `vite build` passes, and live HTTPS LAN + localhost proxy smoke test passes.
- Files touched: `.gitignore`, `README.md`, `IMPLEMENTATION.md`, `PROJECT_STATE.md`, `CHANGES.md`, `scripts/generate_cert.py`, `certs/.gitkeep`, `backend/**`, `frontend/**`.
- Revert: `git checkout v0.0.1`

## v0.0.1 - 2026-11-27
- Added `README.md`, `IMPLEMENTATION.md`, `CHANGES.md`, `PROJECT_STATE.md`, `docs/THREAT_MODEL.md`.
- Decisions: FastAPI + React/Vite/Tailwind + SQLite; AES-256-GCM + RSA-2048; max upload 50 MB; roles Admin/User/Viewer.
- Revert: `git checkout v0.0.1` (docs only, no code yet).

<!-- Template:
## vX.Y.Z - YYYY-MM-DD
- What changed
- Files touched
- Revert: git checkout vX.Y.Z
-->
