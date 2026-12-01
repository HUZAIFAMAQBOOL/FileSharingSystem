# Live Demo Script (Localhost & Same Wi-Fi / LAN)

This runbook walks through a **7-minute live demonstration** covering encryption at rest, multi-PC LAN HTTPS file sharing, RBAC, revocation, account lockout, and tamper detection.

---

## Pre-Demo Checklist (Host PC)

### 1. Generate Local HTTPS Certificate (includes current Wi-Fi IP)
* **Linux:** `backend/.venv/bin/python scripts/generate_cert.py`
* **Windows (PowerShell):** `backend\.venv\Scripts\python scripts\generate_cert.py`
* Note the printed LAN IP (e.g., `192.168.1.42` or `10.7.48.52`).

### 2. Seed the Initial Admin Account
* **Linux:** `backend/.venv/bin/python scripts/seed_admin.py --username admin --email admin@local.test --password AdminDemo123`
* **Windows (PowerShell):** `backend\.venv\Scripts\python scripts\seed_admin.py --username admin --email admin@local.test --password AdminDemo123`

### 3. Start Backend & Frontend (Two Terminals)
* **Terminal 1 (Backend on `127.0.0.1:8000`):**
  * Linux: `cd backend && .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000`
  * Windows: `cd backend; .venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8000`
* **Terminal 2 (Frontend HTTPS on `0.0.0.0:5173`):**
  * Linux / Windows: `cd frontend && npm run dev`
* *(Windows Firewall tip: if another PC on Wi-Fi cannot connect, allow inbound TCP port `5173` on Private networks.)*

---

## Live Demo Walkthrough (7 Minutes)

### Part 1: Registration & Encrypted Upload (Host PC — `https://localhost:5173`)
1. Open **`https://localhost:5173`** (accept the one-time local self-signed HTTPS warning).
2. Switch to **Register** and create **`alice`** (`alice@local.test`, `AlicePass123`). Point out the notice explaining RSA-2048 key generation and scrypt private-key encryption.
3. Also register **`bob`** (`bob@local.test`, `BobPass123`).
4. Sign in as **`alice`** → upload a sample text file (e.g., `secret_plan.txt` containing readable text).
5. **Show Encryption at Rest:** Open `backend/storage/` in a terminal or file explorer:
   * Only a random UUID `.enc` file exists (original filename is hidden).
   * Viewing its contents shows unreadable binary ciphertext—no plaintext strings exist anywhere on disk.

### Part 2: Cross-PC Sharing Over Same Wi-Fi / LAN
1. As **`alice`**, click **Share** on `secret_plan.txt`, select **`bob`**, and click **Share**.
   * Explain: Alice's session unwrapped the AES-256 key and re-wrapped it with Bob's RSA-2048 public key (`OAEP`).
2. On the **second PC on the same Wi-Fi** (or a separate browser/incognito window):
   * Open **`https://<HOST-LAN-IP>:5173`** (accept the one-time self-signed cert warning).
   * Sign in as **`bob`**.
   * Open **Shared with Me** → `secret_plan.txt` appears!
   * Click **Download** → file downloads and displays the green verification banner confirming **AES-256-GCM + SHA-256 + RSA-PSS signature verified**.

### Part 3: Instant Revocation
1. Back on **Alice's** browser, open **Share** on `secret_plan.txt` and click **Revoke** next to `bob`.
2. Back on **Bob's** PC, click **Refresh** → `secret_plan.txt` disappears immediately (and any direct request to `/api/files/<id>/download` returns `403 Forbidden`).

### Part 4: Brute-Force Lockout, Admin Unlock & RBAC Separation
1. Log out on Bob's browser and attempt **5 wrong passwords** for `bob`:
   * Attempts 1–4 fail with `Invalid username or password` (`401`).
   * Attempt 5 triggers **`Account temporarily locked`** (`423 Locked` for 15 minutes)—even entering the correct password is now rejected.
2. Sign in as **`admin`** (`AdminDemo123`):
   * Highlight the **Admin Least-Privilege Boundary** banner (Admin has no file vault and gets `403` on file endpoints).
   * In **User Management**, change `bob`'s role from `user` to **`viewer`** and click **Unlock** on `bob`.
   * Sign back in as **`bob`** on the second PC → login works again, and `bob` now sees the **Viewer** badge (upload/share/delete disabled).

### Part 5: Live Tamper Detection (Blob & Audit Log)
1. **Tampered Encrypted Blob:**
   * Flip 1 byte in Alice's `.enc` file in `backend/storage/` (e.g., `python3 -c "p='backend/storage/<uuid>.enc'; b=bytearray(open(p,'rb').read()); b[0]^=1; open(p,'wb').write(b)"`).
   * Try downloading as **`alice`** → rejected immediately with **`409 Conflict: AES-GCM authentication tag verification failed (tampered blob)`**!
2. **Audit Log & Hash-Chain Verification:**
   * Switch to **`admin`** → open **Hash-Chained Audit Log**:
     * Filter by `integrity_failure` to show the tamper attempt was logged with actor, file ID, and IP.
     * Click **Re-Verify Chain** → green **`Hash Chain Verified Intact`**.
   * *(Optional dramatic finale)* Modify one row's `details` directly in `backend/app.db` using SQLite, click **Re-Verify Chain** → turns bright red: **`Tampering Detected!`** pinpointing the exact modified entry ID.

---

## Backup Command: Automated Proof
If short on time during Q&A, run the full 36-test security suite live:
```bash
cd backend && .venv/bin/pytest -v
```
