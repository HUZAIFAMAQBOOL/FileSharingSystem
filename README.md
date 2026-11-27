# Secure File Sharing System

> Information Security semester project. Student: **[TBD]** | Course: **[TBD]** | Instructor: **[TBD]**

## 1. Context and scope
**Assignment (Project #1):** Build a web application for uploading and sharing files with encryption and access control.

- **Key security concepts to cover:** AES, RSA, authentication, authorization, CIA triad.
- **Official implementation plan:**
  1. Web app with user registration, login, RBAC, and secure file upload/download.
  2. AES-based file encryption, secure key management, integrity verification, and audit logging.
- **Scope:** locally run MVP. Zero cost. No cloud, no paid services, no production hosting.
- **Out of scope:** email, payments, 2FA, share expiry, admin password recovery, multi-server deployment.
- **Deliverables:** code, report, presentation, and a threat model (`docs/THREAT_MODEL.md`).

## 2. Tech stack (all free and open source)
| Layer | Choice |
|---|---|
| Backend | Python + FastAPI + Uvicorn |
| Crypto | `cryptography` (AES-256-GCM, RSA-2048 OAEP/PSS, scrypt) |
| Password hashing | `argon2-cffi` |
| Auth | JWT in HttpOnly cookie + CSRF protection |
| DB | SQLite + SQLAlchemy |
| Rate limiting | `slowapi` plus account lockout |
| Frontend | React + Vite + Tailwind CSS |
| Storage | Local `backend/storage/` folder, encrypted blobs only |
| Tests | pytest |

Dev environment: Windows, PowerShell, Python 3.14, Node 26. If a package lacks Python 3.14 support, ask the user before switching versions.

## 3. Security design
- **Registration:** generate an RSA-2048 key pair. The private key is encrypted with a key derived from the user's password (scrypt). There is **no recovery**: a forgotten password means that user's files are unrecoverable (accepted for the MVP).
- **Upload:** random 256-bit AES key encrypts the file with AES-GCM. The AES key is wrapped with the owner's RSA public key (OAEP). A SHA-256 hash of the plaintext is stored for integrity. Plaintext is never written to disk.
- **Download:** the AES key is unwrapped with the user's private key (unlocked only during the session), the file is decrypted, and integrity is verified.
- **Sharing:** the owner's session unwraps the AES key and re-wraps it with the recipient's public key. Revoking deletes that wrapped key.
- **RBAC roles:**
  - **Admin:** manage users, view audit logs. Cannot read file contents.
  - **User:** upload, share and download own files.
  - **Viewer:** download only files shared with them.
- **Audit log:** append-only, hash-chained table. Events: login, failed login, upload, download, share, revoke, integrity failure.
- **Limits:** max upload **50 MB**. Account locks for 15 minutes after 5 failed logins. Per-IP request rate limit.

## 4. Planned folder structure
```
InfoSec Semester Project/
  README.md  IMPLEMENTATION.md  CHANGES.md  PROJECT_STATE.md
  docs/THREAT_MODEL.md
  backend/   (FastAPI app, crypto, models, tests, storage/)
  frontend/  (React + Vite + Tailwind)
```

## 5. How to run (filled in as built)
See `PROJECT_STATE.md` for what currently works. Run commands will be added once the backend and frontend exist.

## 6. Rules for AI assistants working on this project
- Read `PROJECT_STATE.md` first, then `IMPLEMENTATION.md`.
- Do not assume. If something is unknown, ask the user.
- Keep everything free and local. No paid services.
- Never store plaintext files, plaintext private keys or plaintext passwords.
- After each step: update `PROJECT_STATE.md`, add an entry to `CHANGES.md`, and make a git commit and tag.
- Do not invent student, course or instructor details.
