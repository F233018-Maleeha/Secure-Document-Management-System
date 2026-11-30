# SecureDocs — Secure Document Management System

**CS3002 Information Security — Semester Project** · FAST-NUCES Chiniot-Faisalabad Campus

| Member | Roll No. |
|---|---|
| Talha Younis | 23F-3006 |
| Maleeha Saleem | 23F-3018 |
| Muhammad Aneeq | 23F-3054 |

SecureDocs is a web application for storing, sharing and auditing confidential documents. The
goal is a system whose security decisions can be defended, not one with the most features. Every
document is encrypted with its own key before it reaches the disk. Every request is authorized on
the server. Every security-relevant action is written to a tamper-evident audit trail.


## 1. Features → manual requirements

| Manual requirement (Part 2) | Implementation |
|---|---|
| User identity management & authentication | Registration with a password policy. **Argon2id** password hashing. Opaque **server-side sessions** in an `HttpOnly`, `SameSite=Strict` cookie, with idle and absolute timeouts. **CSRF tokens**. Account **lockout** after 5 failures. Per-IP **rate limiting**. Change password, "sign out everywhere", and admin reset with forced change. |
| Upload, storage, retrieval, deletion | Upload validation by extension allow-list, **magic bytes**, size and file-name sanitisation. Download streamed from memory with `no-store`. Owner-only deletion destroys both the blob and its wrapped key. Editors can upload a **new version**. |
| Protecting confidential contents | **AES-256-GCM envelope encryption**. Each document version has its own random DEK, which is wrapped by a versioned **KEK** held outside the DB. AAD binds each ciphertext to its document. KEK rotation is handled by `scripts/rotate_kek.py`. |
| Document-level access control | A single `authorize()` policy check runs on every document request. Model: **RBAC** system roles (`admin` / `user`), **DAC** document grants (`viewer` / `editor`), and **ABAC** conditions (expiry, revocation, active account). Documents use random UUID IDs. Unknown and unauthorized documents both return `404`. **Admins cannot read documents.** |
| Controlled sharing | The owner shares by exact username, with optional expiry. Permissions can be changed or **revoked**, and the change applies on the very next request. Grant IDs are bound to their document. |
| Verify whether a document was modified | `GET /api/documents/{id}/verify` checks five things: metadata **HMAC**, blob present, key unwrap, **GCM tag** and **SHA-256**. Tampered documents are never served (HTTP 409). An admin **integrity scan** checks every document. |
| Audit trail | Append-only `audit_logs`: **SQLite triggers** block UPDATE and DELETE, an **HMAC-SHA256 hash chain** links the records, and an **external head anchor** detects truncation. Each record holds IP, user-agent, actor and target. No secrets or contents are logged. The admin has search, chain verification and **suspicious-activity alerts**. Owners can see the access history of their own documents. |

Security headers: strict CSP (no inline script), `X-Frame-Options: DENY`, `nosniff`,
`Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on the API. The frontend never uses
`innerHTML` for data.

---

## 2. Setup and Running

### Prerequisites
- Python 3.11 or later (tested with Python 3.13).
- No external database or services required.

### Step 1: Clone the Repository
```bash
git clone https://github.com/F233018-Maleeha/Secure-Document-Management-System.git
cd Secure-Document-Management-System
```

### Step 2: Create and Activate Virtual Environment
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

For Linux/macOS:
```bash
source .venv/bin/activate
```

### Step 3: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 4: Initialize Environment
```bash
python scripts/init_env.py
```
This generates a `.env` file containing fresh random cryptographic keys. **Never commit this file to GitHub.**

### Step 5: Seed Demo Data (Optional)
```bash
python scripts/seed_demo.py
```
Creates demo users and documents for testing.

### Step 6: Run the Application
```bash
python run.py
```

Access the application at:

`http://127.0.0.1:8000`

### Demo accounts (test data only — not real secrets)

`seed_demo.py` creates these accounts. All of them use the password **`SecureDocs#2026`**.

| User | Role | Seeded data |
|---|---|---|
| `admin` | administrator | none (admins cannot open others' documents) |
| `alice` | user | owns `q3_salary_report.csv` (shared with bob as viewer), `project_plan.md` (carol editor, bob viewer until 2030), `contract_draft.pdf` (private) |
| `bob` | user | owns `bob_private_notes.txt`, `network_diagram.png` |
| `carol` | user | editor on `project_plan.md` |
| `dave` | user | no documents, no shares (use him for unauthorized-access tests) |

To create a real administrator instead, run `python scripts/create_admin.py <username> <email>`.
The script asks for the password interactively. Self-registration always creates a normal `user`.

### Other scripts

| Command | Purpose |
|---|---|
| `python -m pytest` | Runs the automated test suite (45 tests). |
| `python scripts/security_demo.py` | Runs the **7 adversarial scenarios of Part 3** against an isolated throw-away instance and writes evidence to `docs/evidence/`. |
| `python scripts/verify_audit.py` | Verifies the audit chain offline. Exits with code 1 if tampering is detected. |
| `python scripts/rotate_kek.py [--retire-old]` | Rotates the KEK by re-wrapping every DEK, then optionally retires old keys. **Stop the server and back up `data/` and `.env` first.** |
| `python docs/make_diagrams.py` | Regenerates the architecture and crypto diagrams. |

To reset the demo, stop the server, delete the `data/` folder and run `seed_demo.py` again.

---

## 3. Project layout

```
SDMS-Final/
├── app/
│   ├── main.py              app factory, security headers, error handling
│   ├── config.py            fail-closed configuration (refuses to start without valid keys)
│   ├── context.py           wires DB, keyring, storage, audit logger
│   ├── models.py            SQLAlchemy schema
│   ├── database.py          engine, SQLite pragmas, append-only audit triggers
│   ├── api/                 HTTP layer: auth.py, documents.py (incl. sharing), admin.py, deps.py
│   ├── services/            access.py (policy), documents.py, audit.py, sessions.py, alerts.py
│   └── security/            crypto.py, passwords.py, storage.py, ratelimit.py
├── frontend/                index.html, app.html, static/css, static/js (CSP-compatible)
├── scripts/                 init_env, create_admin, seed_demo, rotate_kek, verify_audit, security_demo
├── tests/                   pytest suite (auth, documents, sharing/access, integrity/audit)
├── test_data/               fictional sample documents
└── docs/                    GAP_ANALYSIS.md, diagrams/, screenshots/, evidence/
```

Runtime data lives in `data/`, which is git-ignored:

* `data/sdms.db`: SQLite database holding metadata, wrapped keys, grants, sessions and the audit log.
* `data/blobs/`: ciphertext only, stored under random file names.
* `data/anchor/audit_head.json`: the audit head anchor. In production it would be shipped to separate WORM or log storage.

---

## 4. API summary

| Method & path | Who |
|---|---|
| `POST /api/auth/register` · `POST /api/auth/login` | public (rate limited) |
| `POST /api/auth/logout` · `POST /api/auth/logout-all` · `GET /api/auth/me` · `POST /api/auth/change-password` | signed in |
| `GET /api/users/lookup?username=` | signed in (exact match, returns id and username only) |
| `GET/POST /api/documents` · `GET /api/documents/shared-with-me` | signed in |
| `GET /api/documents/{id}` · `/download` · `/verify` | owner, editor, viewer |
| `PUT /api/documents/{id}/content` | owner, editor |
| `DELETE /api/documents/{id}` · `GET/POST /api/documents/{id}/grants` · `PATCH/DELETE …/grants/{gid}` · `GET …/activity` | owner |
| `GET /api/audit/me` | signed in (own actions) |
| `GET /api/admin/users` · `PATCH /api/admin/users/{id}` · `POST …/unlock` · `POST …/reset-password` | admin |
| `GET /api/admin/audit` · `GET /api/admin/audit/verify` · `GET /api/admin/alerts` · `POST /api/admin/integrity-scan` · `GET /api/admin/stats` | admin |

Every request that changes state must send the `X-CSRF-Token` header. Its value is returned by
login and by `/api/auth/me`.

---

## 5. Known limitations 

* The KEK is kept in `.env`. Production would use an HSM or KMS, and server-side encryption means
  the server (and anyone who fully compromises it) can decrypt. End-to-end encryption was
  considered and rejected; the report explains why.
* A database leak exposes metadata: file names, sizes, owners, the sharing graph and plaintext SHA-256.
* Revocation cannot recall copies that were already downloaded.
* The audit log is tamper-*evident*, not tamper-*proof*. The anchor should live on separate append-only storage.
* Single-process prototype: rate limiting is in memory and storage is SQLite.
* Development runs over plain HTTP. Set `SDMS_COOKIE_SECURE=true` and serve behind TLS in production.

## 6. Acknowledgements and third-party libraries

FastAPI and Starlette (MIT), Uvicorn (BSD), SQLAlchemy (MIT), **pyca/cryptography** (Apache-2.0 / BSD;
OpenSSL backend), **argon2-cffi** (MIT), python-dotenv (BSD), python-multipart (Apache-2.0),
email-validator (Unlicense), pytest and httpx (testing), matplotlib (diagrams). No cryptographic
algorithm is implemented in this project; only vetted library primitives are used. Design
references: NIST SP 800-38D (GCM), NIST SP 800-57 (key management), OWASP ASVS 4.0, the OWASP
Password Storage, Session Management and CSRF Cheat Sheets, and RFC 9106 (Argon2).
