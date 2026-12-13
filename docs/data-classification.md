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
| Session and email tokens | Restricted | stored as hashes | sessions 7 days after expiry, email tokens 1 day |
| Audit log | Restricted | encrypted detail, hash chain, Auditor only | 365 days, then purged automatically |
| Backups | Restricted | AES-256-GCM, object lock | 14 days local, 30 days locked offsite |
| Keys, certificates, `.env` | Restricted | never in git; offline sealed copy | rotate yearly or after an incident |

## Non-production environments

Staging uses generated demo data. If production data ever has to be copied there, run `deploy/mask.sql` immediately after loading it: it replaces names, usernames and emails with pseudonyms and removes password hashes, secrets and sessions.

## Encryption at rest, honestly stated

Passwords, authenticator secrets, names, email addresses, log details, datasheets and backups are encrypted or hashed by the application. Usernames and stock records are not encrypted column by column; turn on full-disk encryption (BitLocker or LUKS) on the host to cover the database files.
