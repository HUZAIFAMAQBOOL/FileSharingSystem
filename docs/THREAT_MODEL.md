# Threat Model — Secure File Sharing System

> Information Security Semester Project | Student: **[TBD]** | Course: **[TBD]** | Instructor: **[TBD]**

## 1. System Overview & Trust Boundaries

The Secure File Sharing System is a locally hosted web application accessible over `localhost` and a **same Wi-Fi / LAN** network via local HTTPS.

```mermaid
flowchart LR
    subgraph Client["Client PC (Host or Same Wi-Fi/LAN Browser)"]
        Browser["React SPA (HTTPS :5173)\nHttpOnly+Secure JWT + CSRF Cookie"]
    end

    subgraph Host["Host PC (Trusted Local Server)"]
        Vite["Vite HTTPS Server (0.0.0.0:5173)\nSelf-Signed SAN Cert + /api Proxy"]
        API["FastAPI Backend (127.0.0.1:8000)\nArgon2id, scrypt, AES-GCM, RSA-OAEP/PSS\nIn-Memory Session Key Cache"]
        DB[("SQLite DB (backend/app.db)\nUsers, Encrypted PrivKeys, FileKeys, AuditLogs")]
        Storage[("backend/storage/\nEncrypted UUID .enc Blobs Only")]
    end

    Browser -- "TLS (Local HTTPS)" --> Vite
    Vite -- "Localhost HTTP Proxy (/api)" --> API
    API --> DB
    API --> Storage
```

### Trust Boundaries
1. **LAN Network Boundary (Browser ↔ Vite HTTPS):** Untrusted shared Wi-Fi; protected by TLS (local self-signed SAN certificate) and `Secure` + `HttpOnly` + `SameSite=Lax` cookies.
2. **Application Boundary (HTTP Request ↔ FastAPI):** Untrusted user inputs, headers, and multipart uploads; protected by Pydantic validation, double-submit CSRF tokens, `slowapi` per-IP rate limiting, and RBAC dependencies.
3. **Storage Boundary (FastAPI RAM ↔ SQLite & `backend/storage/`):** Disk is treated as potentially readable or modifiable by an offline attacker or curious administrator; protected by AES-256-GCM encryption (with `file_id` AAD), RSA-2048 OAEP key wrapping, RSA-2048 PSS signatures, scrypt-encrypted private keys, Argon2id password hashes, and a SHA-256 hash-chained audit log.

---

## 2. Protected Assets

| Asset | Sensitivity | Where Stored | Protection Mechanism |
|---|---|---|---|
| Uploaded file contents | High (Confidentiality & Integrity) | `backend/storage/<uuid>.enc` | Random 256-bit AES-256-GCM key + 96-bit nonce + `file_id` AAD; plaintext never written to disk |
| Per-file AES-256 keys | Critical | `file_keys.wrapped_aes_key` (SQLite) | Encrypted per authorized user with recipient's RSA-2048 public key (OAEP-SHA256) |
| User RSA-2048 private keys | Critical | `users.encrypted_private_key` (SQLite) & RAM while logged in | Encrypted at rest via `scrypt` (`N=2^15, r=8, p=1`) + AES-256-GCM (`rsa-private-key-v1` AAD); held in RAM only during active session |
| User passwords | Critical | `users.password_hash` (SQLite) | Argon2id (`argon2-cffi`); plaintext never stored |
| Session & CSRF tokens | High | Browser cookies (`HttpOnly`, `Secure`, `SameSite=Lax`) | HS256 JWT (>=32-byte secret) bound to server-side `session_id` + double-submit `X-CSRF-Token` |
| Audit log history | High (Integrity & Non-repudiation) | `audit_logs` (SQLite) | Append-only SHA-256 hash chain (`entry_hash = SHA256(canonical_fields || prev_hash)`) |

---

## 3. STRIDE Threat Analysis

| Category | Threat / Attack Vector | Implemented Mitigation | Verification |
|---|---|---|---|
| **S — Spoofing** | Credential stuffing / brute-force login | Argon2id password hashing; 5-attempt account lockout for 15 minutes (`423 Locked`); `slowapi` per-IP rate limit (`10/min` on auth routes) | `test_auth.py` |
| **S — Spoofing** | Forged or `alg=none` JWT session cookie | Strict HS256 signature + `exp`/`sid` verification in PyJWT AND mandatory server-side `session_key_store` lookup | `test_security.py`, `test_auth.py` |
| **S — Spoofing** | Replaying a stolen JWT after logout or server restart | Logout/restart evicts `session_id` from in-memory `session_key_store`, immediately invalidating the JWT | `test_auth.py` |
| **T — Tampering** | Modifying encrypted `.enc` blob on disk | AES-256-GCM authentication tag rejects any single-bit flip (`409 Conflict`) and logs `integrity_failure` | `test_files.py`, `test_crypto.py` |
| **T — Tampering** | Swapping two encrypted blobs on disk | `file_id` is passed as AES-GCM Additional Authenticated Data (AAD), binding ciphertext to its DB record | `test_files.py` |
| **T — Tampering** | Forging or altering file metadata / uploader identity | Uploader signs plaintext SHA-256 digest with RSA-PSS; verified on every download against `file.owner`'s public key | `test_files.py`, `test_crypto.py` |
| **T — Tampering** | Editing or deleting rows in `audit_logs` to hide tracks | Canonical SHA-256 hash chain verified via `GET /api/admin/audit-logs/verify`; pinpoints exact modified or deleted entry | `test_admin.py`, `test_models.py` |
| **T — Tampering** | Cross-Site Request Forgery (CSRF) forcing upload, share, revoke, delete, logout, or admin action | Double-submit CSRF cookie (`sfs_csrf_token`) + mandatory `X-CSRF-Token` header verified in constant time on all state-changing endpoints | `test_auth.py`, `test_files.py`, `test_sharing.py`, `test_admin.py` |
| **R — Repudiation** | User denies uploading, sharing, revoking, or failing logins | Every security event (`register`, `login`, `logout`, `failed_login`, `upload`, `download`, `delete`, `share`, `revoke`, `integrity_failure`, `admin_action`) is hash-chained with timestamp, actor, target, and client IP; uploads carry RSA-PSS non-repudiation signatures | `test_auth.py`, `test_sharing.py`, `test_admin.py` |
| **I — Information Disclosure** | Offline attacker steals `backend/storage/` and `app.db` | Blobs are AES-256-GCM encrypted with UUID filenames (no plaintext or filenames on disk); AES keys are RSA-OAEP wrapped; RSA private keys are scrypt+AES-GCM encrypted; passwords are Argon2id hashed | `test_files.py`, `test_crypto.py` |
| **I — Information Disclosure** | Eavesdropping on shared Wi-Fi / LAN | Local HTTPS (TLS with self-signed SAN certificate) encrypts traffic between LAN browsers and host Vite server; `Secure` cookies prevent plaintext transmission | Live LAN HTTPS smoke test |
| **I — Information Disclosure** | SQL Injection or API secret leakage | SQLAlchemy parameterized ORM queries; strict Pydantic response schemas excluding password hashes, private keys, nonces, and storage paths | `test_security.py` |
| **I — Information Disclosure** | Path traversal in uploaded filenames (`../../etc/passwd`) | `sanitize_filename()` strips directory components/unsafe chars; storage always uses UUID `.enc` names validated with `Path.is_relative_to()` | `test_security.py`, `test_files.py` |
| **D — Denial of Service** | Memory exhaustion via giant file uploads | Chunked 1 MiB streaming upload reader enforces 50 MB hard cap (`413 Content Too Large`) and cleans up blobs on error | `test_files.py` |
| **D — Denial of Service** | Request flooding / password-hash CPU exhaustion | Per-IP `slowapi` rate limits (`10/min` on auth endpoints, `120/min` default) + 128-char max password length | `test_auth.py` |
| **E — Elevation of Privilege** | `Viewer` tries to upload/share/delete; `User` calls Admin APIs; `Admin` tries to read user files | Centralized RBAC permission matrix (`require_admin`, `require_uploader`, `require_file_sharer`, `require_file_deleter`, `require_file_downloader`) returns `403`; sharing with `Admin` is blocked (`400`) | `test_rbac.py`, `test_files.py`, `test_sharing.py`, `test_admin.py` |
| **E — Elevation of Privilege** | IDOR / cross-tenant access using guessed or leaked file UUID | Every file metadata/download/share/delete endpoint verifies `FileKey` ownership or `file.owner_id == auth.user.id` (`403`) | `test_security.py`, `test_sharing.py` |

---

## 4. CIA Triad Mapping

* **Confidentiality:** AES-256-GCM file encryption, RSA-2048 OAEP key wrapping, scrypt-encrypted RSA private keys, Argon2id password hashing, local HTTPS on LAN, `HttpOnly`+`Secure` cookies, UUID blob filenames, and Admin zero-file-read separation.
* **Integrity (and Authenticity / Non-Repudiation):** AES-256-GCM authentication tags with `file_id` AAD, plaintext SHA-256 digest verification (`hmac.compare_digest`), RSA-2048 PSS uploader digital signatures, and SHA-256 hash-chained audit logs.
* **Availability:** 50 MB chunked upload limits, `slowapi` per-IP rate limiting, account lockout with Admin unlock capability, and atomic blob cleanup on failed uploads.

---

## 5. Known Limitations & Accepted MVP Tradeoffs

1. **No Password Recovery:** Because each user's RSA private key is encrypted solely with a key derived from their password (`scrypt`), forgetting a password permanently renders their encrypted files unrecoverable.
2. **Server-Side In-Memory Session Key Cache:** Unlocked RSA private keys reside in server RAM during an active session (evicted on logout, expiry, account disable, or server restart). A live root compromise of the host machine's memory could inspect active sessions; full end-to-end client-side WebCrypto encryption is out of scope for this MVP.
3. **Self-Signed TLS Certificate on LAN:** Connecting PCs on the same Wi-Fi see a one-time browser certificate warning because the certificate is self-signed rather than issued by a public CA (zero-cost local-only scope).
4. **Revocation Semantics:** Revoking a share deletes the recipient's `FileKey` row so they can no longer download or decrypt the file from the server. As with any file-sharing system, revocation cannot erase plaintext copies a recipient already downloaded earlier, nor does it re-encrypt the blob on disk.
5. **Single-Node Local Deployment:** SQLite + in-memory rate-limit/session stores are designed for single-host local/LAN demonstrations, not horizontal multi-server production scaling.
