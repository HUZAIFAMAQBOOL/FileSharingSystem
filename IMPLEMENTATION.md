# Implementation Plan

Each step ends with tests passing, `PROJECT_STATE.md` updated, a `CHANGES.md` entry, and a git commit with a tag.

| # | Step | Deliverables | Done when |
|---|---|---|---|
| 1 | Project setup | `backend/` venv + FastAPI hello route, `frontend/` Vite+React+Tailwind, `.gitignore` | Both servers run locally |
| 2 | DB and crypto module | SQLAlchemy models (User, File, FileKey, AuditLog); AES-GCM, RSA wrap/unwrap, scrypt key derivation | pytest round-trip tests pass |
| 3 | Authentication | Register (generate keys), login, argon2 hashing, JWT cookie, CSRF, lockout (5 fails, 15 min), rate limit | Auth tests pass |
| 4 | RBAC | Admin / User / Viewer roles, permission dependencies | Forbidden actions return 403 in tests |
| 5 | Encrypted upload/download | 50 MB limit, AES-GCM encryption, SHA-256 integrity check, blob storage | Tampered blob is detected and rejected |
| 6 | Sharing | Share with user, revoke, key re-wrapping, "shared with me" list | Recipient decrypts, revoked user cannot |
| 7 | Audit log and admin | Hash-chained log, admin log viewer, user management | Chain verification passes; tampering is detected |
| 8 | Frontend UI | Login/register, dashboard, upload, share dialog, admin pages | Full flow works in browser |
| 9 | Security testing and docs | Fill `docs/THREAT_MODEL.md`, report, slides, demo script | All docs complete |

## Open items
- Student, course and instructor details (README) are placeholders.
