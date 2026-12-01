# Presentation Slides — Secure File Sharing System

> Student: **[TBD]** | Course: **[TBD]** | Instructor: **[TBD]**

---

## Slide 1: Title
**Secure File Sharing System**
*End-to-End Cryptographic Access Control, RBAC & Tamper-Evident Auditing*
* Information Security Semester Project (Project #1)
* Student: `[TBD]` | Course: `[TBD]` | Instructor: `[TBD]`

*Speaker note: Introduce the problem—ordinary file sharing apps trust the server disk and admins with plaintext files. Our goal is a zero-cost, locally hosted web app demonstrating the full CIA triad.*

---

## Slide 2: Problem Statement & Scope
* **Why build this?** Disk theft, curious admins, silent file corruption, broken access control, and untraceable tampering.
* **Key security concepts covered:** AES-256-GCM, RSA-2048 (OAEP & PSS), scrypt, Argon2id, JWT + CSRF, RBAC, hash-chained audit logs, CIA triad.
* **Scope:** Free, open-source, locally run MVP supporting **localhost** and **same Wi-Fi / LAN** over local HTTPS.
* **Explicitly out of scope:** Cloud hosting, paid services, email, 2FA, password recovery.

---

## Slide 3: Tech Stack & Architecture
* **Backend:** Python 3.14 + FastAPI + Uvicorn + SQLAlchemy (SQLite)
* **Cryptography:** `cryptography` (AES-256-GCM, RSA-2048 OAEP/PSS, scrypt), `argon2-cffi`
* **Web Security:** PyJWT (`HttpOnly`+`Secure` cookies), double-submit CSRF, `slowapi` rate limiting
* **Frontend:** React 19 + Vite 6 + Tailwind CSS v4 (local HTTPS proxy on `0.0.0.0:5173`)
* **Storage:** `backend/storage/` (encrypted UUID `.enc` blobs only; zero plaintext on disk)

---

## Slide 4: Registration & Key Management
* User registers → Backend hashes password with **Argon2id**.
* Backend generates a fresh **RSA-2048** key pair.
* Private key is encrypted with **AES-256-GCM** using a key derived from the password via **scrypt** (`N=2^15, r=8, p=1`, random 16-byte salt).
* At login → Private key is unlocked into a **server-side in-memory session cache** (`SessionKeyStore`), evicted on logout, expiry, account disable, or restart.
* **Tradeoff:** No password recovery (stronger confidentiality, documented limitation).

---

## Slide 5: Hybrid Encryption & Digital Signatures
* **Upload (max 50 MB):**
  1. Generate random **256-bit AES key** + **96-bit nonce**.
  2. Encrypt file in memory with **AES-256-GCM** (`aad = file_id` prevents blob swapping).
  3. Wrap AES key with owner's **RSA-2048 public key (OAEP-SHA256)**.
  4. Compute **SHA-256** of plaintext & sign with uploader's private key (**RSA-PSS**).
  5. Save ciphertext only to `backend/storage/<uuid>.enc`.
* **Download:** Unwrap AES key → decrypt in RAM → verify **GCM tag + SHA-256 + RSA-PSS signature**. Any tamper returns `409 Conflict` + logs `integrity_failure`.

---

## Slide 6: Secure Sharing & Revocation
* **How sharing works (without re-encrypting the file):**
  1. Owner's active session unwraps the AES-256 key.
  2. Backend re-wraps a copy using the recipient's **RSA-2048 public key (OAEP)**.
  3. Stored in `file_keys` (`UniqueConstraint(file_id, user_id)`).
* **Revocation:** Deleting the recipient's `file_keys` row immediately blocks access (`403 Forbidden`).
* **Least privilege:** Sharing with `Admin` accounts is blocked (`400 Bad Request`).

---

## Slide 7: Role-Based Access Control (RBAC)
* **Admin:** Manage users (list, change roles, enable/disable with immediate session eviction, unlock lockouts) + view/verify audit logs. **Cannot read file contents (`403`).**
* **User:** Upload, share/revoke, delete own files, and download own or shared files.
* **Viewer:** Download **only** files explicitly shared with them (`403` on upload/share/delete/admin).
* Enforced at the API layer via centralized FastAPI dependencies (`rbac.py`).

---

## Slide 8: Web & Authentication Defenses
* **Auth cookies:** `HttpOnly`, `Secure`, `SameSite=Lax` over local HTTPS (self-signed SAN cert).
* **CSRF defense:** Double-submit cookie (`sfs_csrf_token`) matched in constant time against `X-CSRF-Token` header on all mutations.
* **Brute-force defense:** Account locks for **15 minutes after 5 failed logins** (`423 Locked`) + `slowapi` per-IP rate limiting (`10/min` on auth).
* **Hardening:** Path-traversal filename sanitization, SQLAlchemy ORM (SQLi-safe), security headers (`nosniff`, `DENY`, `no-referrer`).

---

## Slide 9: Tamper-Evident Audit Logging
* Append-only `audit_logs` table records: `register`, `login`, `logout`, `failed_login`, `upload`, `download`, `delete`, `share`, `revoke`, `integrity_failure`, `admin_action`.
* Each row computes: `entry_hash = SHA256(canonical_fields || prev_hash)` (starting from `GENESIS_HASH = 0x00...00`).
* Admin **Verify Hash Chain** button detects any edited field or deleted row and highlights the exact broken entry ID.

---

## Slide 10: STRIDE Threat Model & CIA Mapping
* **Confidentiality:** AES-256-GCM, RSA-OAEP, scrypt, Argon2id, LAN HTTPS, Admin file isolation.
* **Integrity & Non-Repudiation:** GCM auth tag + `file_id` AAD, SHA-256, RSA-PSS signatures, hash-chained audit logs.
* **Availability:** 50 MB chunked upload cap, `slowapi` rate limiting, lockout + Admin unlock.
* Full STRIDE table & known limitations documented in `docs/THREAT_MODEL.md`.

---

## Slide 11: Testing & Verification Results
* **36 automated `pytest` tests** across 9 test modules — **100% passing**:
  * Crypto round-trip & tamper tests (`test_crypto.py`)
  * Auth, CSRF, lockout, session eviction & rate-limit tests (`test_auth.py`)
  * RBAC 403 matrix & Admin seed tests (`test_rbac.py`)
  * Encrypted upload, tampered blob, corrupted RSA-PSS, swapped blob AAD (`test_files.py`)
  * Sharing & revocation (`test_sharing.py`)
  * Admin & audit-chain tamper detection (`test_admin.py`)
  * SQLi, path traversal, JWT forgery/`alg=none`, IDOR (`test_security.py`)
* Clean frontend production build (`vite build`, 0 vulnerabilities) + live LAN HTTPS verification.

---

## Slide 12: Live Demo & Q&A
* **Demo Flow:**
  1. Register & upload encrypted file → inspect `backend/storage/` (ciphertext only)
  2. Share with recipient → access from **second PC on same Wi-Fi** over HTTPS & decrypt
  3. Revoke share → recipient immediately blocked (`403`)
  4. Account lockout (`423`) → Admin unlock + Admin file isolation (`403`)
  5. Live tamper demo → blob tamper (`409`) & audit log tamper detection in Admin UI
* **Questions?**
