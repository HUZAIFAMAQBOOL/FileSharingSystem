# Secure File Sharing System

> Information Security semester project. Student: **[TBD]** | Course: **[TBD]** | Instructor: **[TBD]**

## 1. Context and scope
**Assignment (Project #1):** Build a web application for uploading and sharing files with encryption and access control.

- **Key security concepts to cover:** AES, RSA, authentication, authorization, CIA triad.
- **Official implementation plan:**
  1. Web app with user registration, login, RBAC, and secure file upload/download.
  2. AES-based file encryption, secure key management, integrity verification, and audit logging.
- **Scope:** locally run MVP (accessible on localhost and same Wi-Fi/LAN over local HTTPS). Zero cost. No cloud, no paid services, no production hosting.
- **Out of scope:** email, payments, 2FA, share expiry, admin password recovery, multi-server deployment.
- **Deliverables:** code, report (`docs/REPORT.md`), presentation (`docs/SLIDES.md`), live demo script (`docs/DEMO_SCRIPT.md`), and threat model (`docs/THREAT_MODEL.md`).

## 2. Tech stack (all free and open source)
| Layer | Choice |
|---|---|
| Backend | Python + FastAPI + Uvicorn |
| Crypto | `cryptography` (AES-256-GCM, RSA-2048 OAEP/PSS, scrypt) |
| Password hashing | `argon2-cffi` |
| Auth | JWT in `HttpOnly` + `Secure` cookie + CSRF protection |
| Transport (LAN) | Local HTTPS via self-signed cert; Vite proxies `/api` to FastAPI |
| DB | SQLite + SQLAlchemy |
| Rate limiting | `slowapi` plus account lockout |
| Frontend | React + Vite + Tailwind CSS |
| Storage | Local `backend/storage/` folder, encrypted UUID blobs only |
| Tests | pytest |

Dev environment: Linux and Windows/PowerShell compatible; Python 3.14, Node 22+ (tested on Node 22 / Node 26). If a package lacks Python 3.14 support, ask the user before switching versions.

## 3. Security design
- **Registration:** generate an RSA-2048 key pair. The private key is encrypted with a key derived from the user's password (scrypt). Self-registration defaults to the **User** role; initial **Admin** is created via a local seed script/env var. There is **no recovery**: a forgotten password means that user's files are unrecoverable (accepted for the MVP).
- **Session key handling:** at login, the user's private key is decrypted and held in a **server-side in-memory session cache** (keyed by session ID in the JWT) and cleared on logout, session expiry, or server restart.
- **Upload:** random 256-bit AES key encrypts the file with AES-GCM. The AES key is wrapped with the owner's RSA public key (OAEP). A SHA-256 hash of the plaintext is stored for integrity and signed with the uploader's private key (**RSA-PSS**) for authenticity/non-repudiation. Plaintext is never written to disk; encrypted blobs are stored under random UUID filenames in `backend/storage/`.
- **Download:** the AES key is unwrapped with the user's session-cached private key, the file is decrypted in memory, and AES-GCM tag, SHA-256 hash, and RSA-PSS uploader signature are verified.
- **Sharing:** the owner's session unwraps the AES key and re-wraps it with the recipient's public key. Revoking deletes that wrapped key.
- **RBAC roles:**
  - **Admin:** list users, change roles, unlock/disable accounts, view and verify audit logs. Cannot read file contents.
  - **User:** upload, share, delete own files, and download own or shared files.
  - **Viewer:** download only files shared with them.
- **Audit log:** append-only, hash-chained table. Events: register, login, logout, failed login, upload, download, delete, share, revoke, integrity failure, and admin actions.
- **Limits:** max upload **50 MB**. Account locks for 15 minutes after 5 failed logins. Per-IP request rate limit.

## 4. Planned folder structure
```
InfoSec Semester Project/
  README.md  IMPLEMENTATION.md  CHANGES.md  PROJECT_STATE.md
  .gitignore
  docs/
    THREAT_MODEL.md  REPORT.md  SLIDES.md  DEMO_SCRIPT.md
  certs/            (local self-signed HTTPS cert & key, git-ignored)
  scripts/          (cross-platform cert generation & helper scripts)
  backend/
    app/            (FastAPI main, config, db, models, schemas, routers, crypto, services)
    tests/          (pytest suite)
    storage/        (encrypted UUID blobs only, git-ignored)
    requirements.txt
  frontend/
    src/            (React + Vite + Tailwind)
```

## 5. How to run

### One-time setup
**Linux / macOS (bash):**
```bash
python3 -m venv backend/.venv
backend/.venv/bin/pip install -r backend/requirements.txt
backend/.venv/bin/python scripts/generate_cert.py
backend/.venv/bin/python scripts/seed_admin.py --username admin --email admin@local.test
cd frontend && npm install
```

**Windows (PowerShell):**
```powershell
python -m venv backend\.venv
backend\.venv\Scripts\pip install -r backend\requirements.txt
backend\.venv\Scripts\python scripts\generate_cert.py
backend\.venv\Scripts\python scripts\seed_admin.py --username admin --email admin@local.test
cd frontend; npm install
```

### Start servers (two terminals)
1. **Backend (FastAPI on `127.0.0.1:8000`):**
   - Linux: `cd backend && .venv/bin/uvicorn app.main:app --reload --host 127.0.0.1 --port 8000`
   - Windows: `cd backend; .venv\Scripts\uvicorn app.main:app --reload --host 127.0.0.1 --port 8000`
2. **Frontend (Vite over local HTTPS on `0.0.0.0:5173`, proxying `/api` to FastAPI):**
   - Linux / Windows: `cd frontend && npm run dev`
3. Open `https://localhost:5173` on your PC, or `https://<your-LAN-IP>:5173` from another PC on the same Wi-Fi (accept the one-time self-signed certificate warning).

### Run backend tests
- Linux: `cd backend && .venv/bin/pytest -v`
- Windows: `cd backend; .venv\Scripts\pytest -v`

## 6. Rules for AI assistants working on this project
- Read `PROJECT_STATE.md` first, then `IMPLEMENTATION.md`.
- Do not assume. If something is unknown, ask the user.
- Keep everything free and local. No paid services.
- Never store plaintext files, plaintext private keys or plaintext passwords.
- After each step: update `PROJECT_STATE.md`, add an entry to `CHANGES.md`, and make a git commit and tag.
- Do not invent student, course or instructor details.
