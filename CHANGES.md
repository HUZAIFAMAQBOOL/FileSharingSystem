# Changelog

Newest first. Every version has a matching git tag (`vX.Y.Z`). To go back: `git checkout vX.Y.Z` (view only) or `git revert <commit>` (undo a change).

## v1.0.0 - 2026-12-01
- Completed Step 9 (Security testing and docs) — all 9 implementation plan milestones finished!
- Added `backend/tests/test_security.py` testing SQL injection resistance, path traversal blocking, forged/`alg=none` JWT rejection, security headers, secret non-disclosure, and cross-tenant IDOR isolation; all **36/36 pytest tests pass**.
- Completed all project documentation deliverables:
  - `docs/THREAT_MODEL.md` — Architecture & trust boundaries, asset inventory, full STRIDE analysis, CIA mapping, and known MVP limitations.
  - `docs/REPORT.md` — Full submission-ready semester project report.
  - `docs/SLIDES.md` — 12-slide presentation outline with speaker notes.
  - `docs/DEMO_SCRIPT.md` — Step-by-step live demo script for localhost & same Wi-Fi/LAN.
- Files touched: `backend/tests/test_security.py`, `docs/THREAT_MODEL.md`, `docs/REPORT.md`, `docs/SLIDES.md`, `docs/DEMO_SCRIPT.md`, `README.md`, `PROJECT_STATE.md`, `CHANGES.md`.
- Revert: `git checkout v0.8.0`

## v0.8.0 - 2026-12-01
- Completed Step 8 (Frontend UI).
- Upgraded `frontend/src/api/client.js` with automatic double-submit `X-CSRF-Token` header handling, multipart upload support, verified blob downloads (`X-File-SHA256`, `X-Signature-Verified`), and typed `authApi`, `filesApi`, and `adminApi` wrappers.
- Built shared UI components (`Navbar.jsx`, `ToastBanner.jsx`, `ShareModal.jsx`) and role-aware pages:
  - `AuthPage.jsx` — Sign In / Register tabs with RSA-2048 & no-recovery notice and clear lockout/rate-limit error reporting.
  - `FilesDashboard.jsx` — Encrypted upload (50 MB limit), My Files (Download, Share, Delete), and Shared with Me (for both `User` and `Viewer`).
  - `AdminDashboard.jsx` — User Management (role dropdown, enable/disable, unlock) and Hash-Chained Audit Log viewer with filtering and live chain tamper verification.
- Verified `npm run build` (`vite build`, 0 errors) and live end-to-end HTTPS smoke test through Vite's `/api` proxy (register, login with Secure HttpOnly cookies, upload, share, recipient decrypt).
- Files touched: `frontend/src/App.jsx`, `frontend/src/api/client.js`, `frontend/src/components/*`, `frontend/src/pages/*`, `PROJECT_STATE.md`, `CHANGES.md`.
- Revert: `git checkout v0.7.0`

## v0.7.0 - 2026-12-01
- Completed Step 7 (Audit log and admin).
- Added Admin schemas (`schemas/admin.py`) and endpoints (`routers/admin.py`) wired into `main.py`:
  - `GET /api/admin/users` (list all accounts without exposing secrets)
  - `PATCH /api/admin/users/{user_id}/role` (CSRF + self-demotion guard, logs `admin_action`)
  - `PATCH /api/admin/users/{user_id}/status` (CSRF + self-disable guard, immediately evicts sessions on disable, logs `admin_action`)
  - `POST /api/admin/users/{user_id}/unlock` (CSRF, resets lockout counters, logs `admin_action`)
  - `GET /api/admin/audit-logs` (filterable by `event_type` and `actor_username`, newest first)
  - `GET /api/admin/audit-logs/verify` (verifies SHA-256 hash chain across all entries and pinpoints tampering index/entry ID)
- Added `tests/test_admin.py` verifying 403 RBAC guards, user management, session eviction, and audit chain tamper detection (modified & deleted rows); all 31 tests pass.
- Files touched: `backend/app/schemas/admin.py`, `backend/app/routers/admin.py`, `backend/app/main.py`, `backend/tests/test_admin.py`, `PROJECT_STATE.md`, `CHANGES.md`.
- Revert: `git checkout v0.6.0`

## v0.6.0 - 2026-12-01
- Completed Step 6 (Sharing).
- Added sharing schemas (`ShareFileRequest`, `ShareRecipientResponse`, `SharedFileResponse`, `ShareableUserResponse`) and endpoints in `routers/files.py`:
  - `GET /api/files/shared-with-me` (lists files shared with current `User` or `Viewer`)
  - `GET /api/files/shareable-users` (lists active `User` and `Viewer` accounts for share dialog)
  - `GET /api/files/{file_id}/shares` (owner-only list of active recipients)
  - `POST /api/files/{file_id}/share` (CSRF + owner-only; unwraps AES key with owner's session private key, re-wraps with recipient's RSA-2048 public key, blocks sharing with self or Admin, logs `share`)
  - `DELETE /api/files/{file_id}/shares/{recipient_user_id}` (CSRF + owner-only; deletes recipient's `FileKey`, logs `revoke`)
- Added `tests/test_sharing.py` verifying recipient decryption, revocation, RBAC, and audit hash chain; all 28 tests pass.
- Files touched: `backend/app/schemas/files.py`, `backend/app/routers/files.py`, `backend/tests/test_sharing.py`, `PROJECT_STATE.md`, `CHANGES.md`.
- Revert: `git checkout v0.5.0`

## v0.5.0 - 2026-12-01
- Completed Step 5 (Encrypted upload/download).
- Added encrypted blob storage helpers (`services/storage.py`) enforcing 50 MB chunked upload limits, filename/path-traversal sanitization, and UUID `.enc` blob filenames (plaintext never written to disk).
- Added file router (`routers/files.py`) and schemas (`schemas/files.py`): `POST /api/files/upload` (AES-256-GCM bound to `file_id` AAD, RSA-OAEP key wrap, RSA-PSS signature), `GET /api/files`, `GET /api/files/{file_id}`, `GET /api/files/{file_id}/download` (verifies AES-GCM tag, SHA-256 hash, and RSA-PSS signature; rejects with 409 and logs `integrity_failure` on tampering), and `DELETE /api/files/{file_id}` (owner-only, CSRF-protected).
- Isolated `settings.storage_dir` per test in `tests/conftest.py` and added `tests/test_files.py`; all 27 tests pass.
- Files touched: `backend/app/schemas/files.py`, `backend/app/services/storage.py`, `backend/app/routers/files.py`, `backend/app/main.py`, `backend/tests/conftest.py`, `backend/tests/test_files.py`, `PROJECT_STATE.md`, `CHANGES.md`.
- Revert: `git checkout v0.4.0`

## v0.4.0 - 2026-12-01
- Completed Step 4 (RBAC).
- Added centralized RBAC permission matrix (`Permission`, `ROLE_PERMISSIONS`) and reusable FastAPI dependencies (`require_roles`, `require_permission`, `require_admin`, `require_uploader`, `require_file_sharer`, `require_file_deleter`, `require_file_downloader`) in `services/rbac.py`.
- Added `GET /api/auth/permissions` for role/permission introspection.
- Added idempotent initial Admin seed service (`services/seed_admin.py`), optional startup env-var seeding, and cross-platform CLI (`scripts/seed_admin.py`).
- Added `tests/test_rbac.py` verifying 403 enforcement across Admin, User, and Viewer roles (including confirming Admin cannot read/download files); all 21 tests pass.
- Files touched: `backend/app/services/rbac.py`, `backend/app/services/seed_admin.py`, `backend/app/routers/auth.py`, `backend/app/schemas/auth.py`, `backend/app/config.py`, `backend/app/main.py`, `backend/.env.example`, `scripts/seed_admin.py`, `backend/tests/test_rbac.py`, `README.md`, `PROJECT_STATE.md`, `CHANGES.md`.
- Revert: `git checkout v0.3.0`

## v0.3.0 - 2026-12-01
- Completed Step 3 (Authentication).
- Added Argon2id password hashing (`services/passwords.py`), thread-safe in-memory session private-key cache (`services/session_store.py`), JWT `HttpOnly`+`Secure` cookie & double-submit CSRF helpers (`services/security.py`), hash-chained audit logger (`services/audit_service.py`), `slowapi` per-IP rate limiter (`services/rate_limit.py`), and auth/CSRF FastAPI dependencies (`services/auth_deps.py`).
- Added `/api/auth/register`, `/api/auth/login`, `/api/auth/logout`, and `/api/auth/me` with 5-attempt/15-minute account lockout and per-IP rate limiting.
- Added shared test fixtures (`tests/conftest.py`) and comprehensive auth tests (`tests/test_auth.py`); all 18 tests pass.
- Files touched: `backend/app/config.py`, `backend/.env.example`, `backend/app/main.py`, `backend/app/routers/auth.py`, `backend/app/schemas/auth.py`, `backend/app/services/*`, `backend/tests/conftest.py`, `backend/tests/test_auth.py`, `PROJECT_STATE.md`, `CHANGES.md`.
- Revert: `git checkout v0.2.0`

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
