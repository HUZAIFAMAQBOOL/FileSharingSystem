# Implementation Plan

Each step ends with tests passing, `PROJECT_STATE.md` updated, a `CHANGES.md` entry, and a git commit with a tag.

| # | Step | Deliverables | Done when |
|---|---|---|---|
| 1 | Project setup | `backend/` venv + FastAPI health route + tests, `frontend/` Vite+React+Tailwind with `/api` proxy & local HTTPS cert script, `.gitignore` | Both servers run locally (and over LAN HTTPS); pytest passes |
| 2 | DB and crypto module | SQLAlchemy models (User, File, FileKey, AuditLog); AES-GCM, RSA-OAEP wrap/unwrap, RSA-PSS sign/verify, scrypt key derivation | pytest round-trip tests pass |
| 3 | Authentication | Register (generate keys), login (in-memory session key cache), logout, argon2 hashing, JWT `HttpOnly`+`Secure` cookie, CSRF, lockout (5 fails, 15 min), rate limit | Auth tests pass |
| 4 | RBAC | Admin / User / Viewer roles, initial Admin seed script, permission dependencies | Forbidden actions return 403 in tests |
| 5 | Encrypted upload/download | 50 MB limit, AES-GCM encryption, SHA-256 + RSA-PSS signature check, UUID blob storage, owner delete | Tampered blob or bad signature is detected and rejected |
| 6 | Sharing | Share with user, revoke, key re-wrapping, "shared with me" list | Recipient decrypts, revoked user cannot |
| 7 | Audit log and admin | Hash-chained log, admin log viewer, user management | Chain verification passes; tampering is detected |
| 8 | Frontend UI | Login/register, dashboard, upload, share dialog, admin pages | Full flow works in browser |
| 9 | Security testing and docs | Fill `docs/THREAT_MODEL.md`, report, slides, demo script | All docs complete |

## Open items
- Student, course and instructor details (README) are placeholders.
