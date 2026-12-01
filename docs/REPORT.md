# Secure File Sharing System — Semester Project Report

| Field | Value |
|---|---|
| **Project Title** | Secure File Sharing System (Project #1) |
| **Student** | **[TBD]** |
| **Course** | **[TBD]** |
| **Instructor** | **[TBD]** |
| **Repository** | `https://github.com/HUZAIFAMAQBOOL/FileSharingSystem.git` |
| **Version** | `v1.0.0` |

---

## 1. Abstract

This project implements a full-stack **Secure File Sharing System** designed to demonstrate applied Information Security principles—specifically hybrid encryption (**AES-256-GCM** + **RSA-2048 OAEP**), digital signatures (**RSA-2048 PSS**), password-based key derivation (**scrypt**), memory-hard password hashing (**Argon2id**), **Role-Based Access Control (RBAC)**, session and CSRF defense, rate limiting, and **tamper-evident hash-chained audit logging**. Built using 100% free and open-source technologies (FastAPI, SQLite, SQLAlchemy, Python `cryptography`, React, Vite, and Tailwind CSS), the application runs locally and supports multi-device collaboration over a shared Wi-Fi/LAN via local HTTPS.

---

## 2. Problem Statement & Objectives

Conventional file-sharing applications often store uploaded files in plaintext on disk or rely solely on application-layer checks, leaving sensitive user data vulnerable to disk theft, curious administrators, silent data corruption, and broken access control.

Our objectives were to build a zero-cost, locally hosted web application that enforces defense-in-depth across the **CIA Triad**:
1. **Confidentiality:** Never write plaintext files, plaintext private keys, or plaintext passwords to disk; isolate Admin accounts from reading file contents; encrypt LAN traffic using local HTTPS.
2. **Integrity & Non-Repudiation:** Detect any single-bit modification, blob swap, or forged signature on download; detect any retroactive editing or deletion of audit logs.
3. **Authentication, Authorization & Availability:** Provide strong Argon2id authentication, `HttpOnly`+`Secure` JWT cookies, double-submit CSRF protection, three-tier RBAC (`Admin`, `User`, `Viewer`), 5-attempt/15-minute account lockout, per-IP rate limiting, and a 50 MB upload cap.

---

## 3. System Architecture

```mermaid
flowchart TD
    UI["React 19 + Tailwind CSS v4 SPA\n(AuthPage, FilesDashboard, ShareModal, AdminDashboard)"]
    Proxy["Vite Dev Server (0.0.0.0:5173)\nLocal HTTPS (Self-Signed SAN Cert) + /api Proxy"]
    API["FastAPI Application (127.0.0.1:8000)"]
    Routers["Routers: /api/health, /api/auth, /api/files, /api/admin"]
    Services["Services: RBAC, SessionKeyStore (RAM), Argon2id, SlowAPI, AuditService"]
    Crypto["Crypto Module: AES-256-GCM, RSA-2048 OAEP/PSS, scrypt, SHA-256"]
    DB[("SQLite (SQLAlchemy ORM)\nusers, files, file_keys, audit_logs")]
    Blobs[("Local Blob Store\nbackend/storage/<uuid>.enc")]

    UI --> Proxy --> API --> Routers --> Services --> Crypto
    Services --> DB
    Services --> Blobs
```

### Same-Wi-Fi / LAN Design
To let another PC on the same Wi-Fi network securely connect without CORS or cross-origin cookie issues:
* `scripts/generate_cert.py` uses Python `cryptography` to generate a local self-signed X.509 certificate whose Subject Alternative Names (SAN) include `localhost`, `127.0.0.1`, `::1`, and the host PC's detected LAN IPv4 address.
* Vite binds to `0.0.0.0:5173` over HTTPS and proxies `/api/*` requests to FastAPI on `127.0.0.1:8000` with `xfwd: true` (preserving client IP for per-IP rate limiting and audit logs).
* Both `localhost` and LAN clients interact with a single HTTPS origin, allowing `HttpOnly; Secure; SameSite=Lax` cookies to function seamlessly.

---

## 4. Cryptographic Design

### 4.1 User Registration & Key Management
* Passwords are hashed with **Argon2id** (`argon2-cffi`) for login verification.
* Each account receives a freshly generated **RSA-2048** key pair (`e = 65537`).
* The RSA private key (PKCS8 PEM) is encrypted using a 256-bit key derived from the user's password and a random 16-byte salt via **scrypt** (`N=2^15, r=8, p=1`), wrapped with **AES-256-GCM** (random 12-byte nonce, AAD `rsa-private-key-v1`).
* Only the public key PEM, encrypted private key ciphertext, salt, and nonce are stored in SQLite. There is intentionally **no password recovery** in this MVP.

### 4.2 Session Key Lifecycle
* Upon successful Argon2id login, the backend decrypts the user's RSA private key into a thread-safe **in-memory `SessionKeyStore`** keyed by a cryptographically random `session_id` (`sid`) embedded in the HS256 JWT.
* The unlocked private key is evicted on **logout**, **session expiry**, **Admin account disable**, or **server restart**, ensuring even a replayed JWT cookie cannot access keys once a session ends.

### 4.3 Hybrid File Encryption & Digital Signatures (Upload / Download)
1. **Upload:**
   * A random **256-bit AES key** and **96-bit nonce** encrypt the file in memory using **AES-256-GCM**, binding `file_id` as **Additional Authenticated Data (AAD)** to prevent cross-file blob swapping.
   * The plaintext **SHA-256** digest is computed and signed using the uploader's unlocked RSA private key with **RSA-PSS (SHA-256, MAX_LENGTH salt)**.
   * The AES key is wrapped using the owner's RSA-2048 public key with **RSA-OAEP (SHA-256 / MGF1-SHA256)**.
   * Only the encrypted ciphertext is written to `backend/storage/<uuid>.enc`.
2. **Download:**
   * The backend verifies the user's role (`User` or `Viewer`) and fetches their `FileKey` row.
   * The AES key is unwrapped with the session's RSA private key, the blob is decrypted in memory, and three checks are enforced sequentially: (1) **AES-GCM tag + `file_id` AAD**, (2) **constant-time SHA-256 match**, and (3) **RSA-PSS uploader signature verification**.
   * Any failure returns `409 Conflict` and writes an `integrity_failure` entry to the audit log.

### 4.4 Secure Sharing & Revocation
* **Share:** The owner's active session unwraps the file's AES key and re-wraps a new copy with the recipient's RSA-2048 public key (`OAEP`), inserting a `FileKey` row. Sharing with `Admin` accounts is rejected (`400`).
* **Revoke:** Deletes the recipient's `FileKey` row, immediately denying future access (`403`) without affecting the owner or other recipients.

### 4.5 Tamper-Evident Audit Logging
Every security event is appended to `audit_logs` with:
```text
entry_hash = SHA256(canonical_json({
  timestamp, actor_id, actor_username, event_type,
  target_type, target_id, ip_address, details, prev_hash
}))
```
where the first entry links to `GENESIS_HASH = "0" * 64`. The Admin verification endpoint (`GET /api/admin/audit-logs/verify`) recomputes the entire chain in order, immediately detecting modified fields or deleted rows and reporting the exact entry ID.

---

## 5. Access Control (RBAC) & Web Defenses

| Role | Upload | Share / Revoke | Delete Own | Download Own / Shared | Manage Users | View & Verify Audit Logs |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **Admin** | No (`403`) | No (`403`) | No (`403`) | No (`403`) | **Yes** | **Yes** |
| **User** | **Yes** | **Yes** | **Yes** | **Yes** | No (`403`) | No (`403`) |
| **Viewer** | No (`403`) | No (`403`) | No (`403`) | **Shared Only** | No (`403`) | No (`403`) |

Additional web security controls:
* **CSRF Protection:** Double-submit cookie (`sfs_csrf_token`) paired with `X-CSRF-Token` header verified via `hmac.compare_digest`.
* **Brute-Force Defense:** 5 consecutive failed logins lock an account for 15 minutes (`423 Locked`), plus `slowapi` per-IP rate limiting (`10/min` on auth endpoints, `120/min` default).
* **Hardened Headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
* **Input & Storage Hardening:** Filename sanitization against path traversal, chunked 50 MB upload cap (`413`), and parameterized SQLAlchemy queries.

---

## 6. Verification & Security Testing

Automated verification was built incrementally across 8 test modules using `pytest` (Python 3.14.4) and Vite production builds:

| Test Module | Coverage |
|---|---|
| `tests/test_health.py` | API health route & security response headers |
| `tests/test_crypto.py` | AES-GCM round-trip/tamper, SHA-256, scrypt, RSA private key encryption, RSA-OAEP wrap/rewrap, RSA-PSS sign/verify, full crypto flow |
| `tests/test_models.py` | SQLAlchemy relationships, `FileKey` uniqueness, cascade deletes, audit log hash-chain tamper detection |
| `tests/test_auth.py` | Argon2id registration, Secure/HttpOnly cookies, session key eviction, CSRF logout, 5-fail lockout & expiry, disabled account, `slowapi` 429 rate limiting, auth audit chain |
| `tests/test_rbac.py` | Complete permission matrix, Admin seed idempotency, 403 enforcement across Admin/User/Viewer |
| `tests/test_files.py` | Encrypted upload (no plaintext/filename on disk), 50 MB limit (`413`), tampered blob (`409` + `integrity_failure`), bad RSA-PSS signature (`409`), swapped blob AAD rejection (`409`), owner delete |
| `tests/test_sharing.py` | RSA-OAEP key re-wrapping, `User` & `Viewer` decryption, Admin share block, revocation (`403`), audit chain |
| `tests/test_admin.py` | User listing, role updates, disable + immediate session eviction, lockout unlock, audit log filtering, modified & deleted row chain detection |
| `tests/test_security.py` | SQL injection resistance, path traversal blocking, forged/`alg=none` JWT rejection, secret-field non-disclosure, IDOR isolation |

All **36 automated backend tests** pass, the React/Tailwind frontend builds cleanly (`vite build`, 0 vulnerabilities), and live end-to-end HTTPS tests through Vite's `/api` proxy confirmed full multi-user upload/share/decrypt functionality.

---

## 7. Limitations & Future Work

* **Client-Side End-to-End Encryption (WebCrypto):** Moving encryption/decryption into the browser would eliminate server-RAM exposure of unlocked private keys.
* **Key Rotation on Revocation:** Re-encrypting large files with a fresh AES key upon revocation would prevent a revoked user who somehow captured an old ciphertext blob from decrypting future versions.
* **Enterprise Features (Out of Scope for MVP):** Trusted CA certificates, TOTP 2FA, expiring share links, encrypted recovery phrases, and PostgreSQL/Redis backing for multi-server deployment.

---

## 8. Conclusion

The Secure File Sharing System satisfies every functional and security goal of the semester assignment. By layering modern authenticated encryption, asymmetric key wrapping, digital signatures, strict RBAC, web attack defenses, and hash-chained auditing—and validating each layer with automated security tests and a full STRIDE threat model (`docs/THREAT_MODEL.md`)—the system demonstrates practical, verifiable security engineering from end to end.
