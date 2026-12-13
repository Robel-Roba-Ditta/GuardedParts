# Data classification, handling and retention

## Classes

| Class | Meaning | Controls |
|---|---|---|
| Public | Harmless if published | No special control |
| Internal | For staff | Signed-in users with a role |
| Confidential | Personal or business-sensitive | Role-restricted, access logged, masked outside production |
| Restricted | Secrets and security evidence | Encrypted or hashed, smallest possible access |

## Inventory

| Data | Class | Protection | Retention and deletion |
|---|---|---|---|
| Sign-in page, guidance text | Public | none | until replaced |
| Part catalogue, shelf locations | Internal | RBAC | while the part exists |
| Stock ledger, requests, adjustments | Confidential | RBAC, append-only, hash chain | 7 years, then archive and delete |
| Prices, supplier details | Confidential | RBAC, export logged | with the part |
| Name, email | Confidential | AES-256-GCM columns, RBAC, TLS | until the person leaves; erased with *Erase personal data* within 30 days |
| Username | Internal | RBAC, TLS; replaced on erasure and masking | until the person leaves |
| Datasheets | Confidential | AES-256-GCM files | with the part |
| Passwords | Restricted | Argon2id hash only | until changed or erased |
| Authenticator secrets, backup codes | Restricted | AES-256-GCM; keyed hash | until reset or erased |
| Session and email tokens | Restricted | access/refresh & email tokens SHA-256 hashed; `Session.csrf` & WebAuthn `Session.challenge` AES-256-GCM encrypted (`DATA_KEY`); `Session.userAgent` encrypted (`PII_KEY`) | sessions 7 days after expiry, email tokens 1 day |
| Audit log | Restricted | encrypted detail, hash chain, Auditor only | 365 days, then purged automatically |
| Backups | Restricted | AES-256-GCM, object lock | 14 days local, 30 days locked offsite |
| Keys, certificates, `.env` | Restricted | never in git; offline sealed copy | rotate yearly or after an incident |

## Non-production environments

Staging uses generated demo data. If production data ever has to be copied there, run `deploy/mask.sql` immediately after loading it: it replaces names, usernames and emails with pseudonyms and removes password hashes, secrets and sessions.

## Encryption at rest, honestly stated

**Encrypted or hashed by the application:**
- Passwords (`User.passwordHash`: salted Argon2id)
- Authenticator secrets (`User.totpSecret`), `Session.csrf` anti-CSRF secrets, and WebAuthn `Session.challenge` tokens (AES-256-GCM under `DATA_KEY`, `enc:...` — Stage 6.6)
- Personal names, email addresses, and `Session.userAgent` metadata (`PII_KEY` AES-256-GCM / SIV `enc:...`), backup codes (`HMAC-SHA256`), and session/email bearer tokens (`SHA-256`)
- Audit log `detail` payloads (`LOG_KEY` AES-256-GCM), uploaded datasheets (`DATA_KEY`), and local/offsite backups (`BACKUP_KEY` AES-256-GCM)

**Intentionally plaintext with functional justification:** `User.username`, `AuditLog` searchable metadata (`at`, `category`, `action`, `result`, `username`, `ip`), `Supplier.name`, `Part` catalogue fields, and ledger records (`StockEntry`, `PartRequest`, `Adjustment`, `RoleRequest`) stay unencrypted in PostgreSQL so unique indexes, FK constraints, running stock arithmetic, log/ledger HMAC hash chains, and Auditor search/Loki aggregation continue functioning without breaking queries. These rely on PostgreSQL RBAC (`gp_app`), mTLS, application RBAC, `deploy/mask.sql`, and host full-disk encryption.

**Host disk encryption check (13 December 2026):** Running `manage-bde -status` from a non-elevated session returned `Access Denied (administrator rights required)`. Non-elevated Win32 Shell inspection of `C:\` (`System.Volume.BitLockerProtection`) returned `1` (`On` / BitLocker protected). **REQUIRES HUMAN ACTION:** run `manage-bde -status` in an elevated Administrator prompt to verify exact cipher strength (XTS-AES) and recovery key protector status.
