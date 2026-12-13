# GuardedParts API

Base address `https://localhost:8443`. All bodies are JSON unless noted. Only the reverse proxy is exposed; the application accepts connections only from the proxy over mutual TLS.

## Rules that apply to every request

- **Session:** `__Host-access` cookie (HttpOnly, Secure, SameSite=Strict, 10 minutes). Every route needs a session that has passed MFA unless marked *public* or *before MFA*.
- **CSRF:** every POST, PUT and DELETE with a session must send the `__Host-csrf` cookie value in `X-CSRF-Token`. A foreign `Origin` header is refused.
- **Step-up:** routes marked *step-up* need an authenticator code entered within the last 5 minutes (`403 STEP_UP`). A backup code or fingerprint sign-in does not count.
- **Limits:** JSON bodies 100 KB, uploads 2 MB, proxy cap 3 MB; 600 requests per minute per address in the application, 20 per second at the proxy.
- **Errors:** `400` invalid input, `401` not signed in, `403` not allowed, `404` not found, `409` conflicts with current state, `413` too large, `429` too many, `500` generic message with a reference number.

## Sign-in and recovery

| Endpoint | Access | Purpose |
|---|---|---|
| `GET /api/auth/challenge` | public | Built-in CAPTCHA challenge for registration |
| `POST /api/auth/register` | public, 5 per hour | Create a Technician account (name, username, email, password) |
| `POST /api/auth/verify-email` | public | Activate with the emailed token |
| `POST /api/auth/login` | public, 20 per 15 min | Password step |
| `POST /api/auth/mfa/setup` | before MFA | QR code for first-time enrolment |
| `POST /api/auth/mfa/verify` | before MFA | Authenticator or backup code; returns backup codes on enrolment |
| `POST /api/auth/mfa/backup-codes` | step-up | Replace backup codes |
| `POST /api/auth/mfa/recover` | public, 5 per hour | Email an MFA reset link (needs password) |
| `POST /api/auth/mfa/reset` | public | Remove MFA with the emailed token |
| `POST /api/auth/password/forgot` | public, 5 per hour | Email a reset link |
| `POST /api/auth/password/reset` | public, 10 per hour | New password with token and second factor |
| `POST /api/auth/step-up` | signed in | Confirm a fresh authenticator code |
| `POST /api/auth/refresh` | refresh cookie | Rotate tokens |
| `POST /api/auth/logout` | before MFA | End the session |
| `POST /api/auth/passkey/register-options` | signed in | Start fingerprint or face set-up |
| `POST /api/auth/passkey/register` | step-up | Save the device |
| `POST /api/auth/passkey/options` | before MFA | Start biometric sign-in |
| `POST /api/auth/passkey/verify` | before MFA | Finish biometric sign-in |
| `POST /api/auth/phish-click` | public | Record a click in the phishing exercise |

## Own account

| Endpoint | Access | Purpose |
|---|---|---|
| `GET /api/account` | signed in | Profile, permissions, sessions, devices |
| `PUT /api/account/profile` | signed in | Change full name |
| `PUT /api/account/password` | step-up | Change password |
| `DELETE /api/account/sessions/:id` | signed in, own only | Sign out a device |
| `DELETE /api/account/passkeys/:id` | step-up, own only | Remove a registered passkey |

## Stock

| Endpoint | Permission (roles) | Purpose |
|---|---|---|
| `GET /api/parts` | parts.read (Technician, Storekeeper, Manager) | List parts |
| `GET /api/parts/:id` | parts.read | Bin card with verified history |
| `POST /api/parts` | parts.write (Manager) | Add a part |
| `PUT /api/parts/:id` | parts.write | Edit a part |
| `GET /api/parts/:id/file` | parts.read | Download datasheet |
| `POST /api/parts/:id/file` | parts.write | Upload PNG, JPEG or PDF (multipart field `file`) |
| `POST /api/parts/:id/movements` | stock.move (Storekeeper) | Receive or return |
| `GET /api/requests` | requests.read (Technician sees own) | Part requests |
| `POST /api/requests` | request.create (Technician) | Request a part |
| `POST /api/requests/:id/decision` | request.decide (Manager) | Approve or decline |
| `POST /api/requests/:id/issue` | request.issue (Storekeeper) | Issue an approved request |
| `GET /api/adjustments` | adjustments.read (Storekeeper, Manager) | Adjustments |
| `POST /api/adjustments` | adjustment.request (Storekeeper) | Propose a correction |
| `POST /api/adjustments/:id/decision` | adjustment.decide (Manager, not own) | Approve or decline |
| `GET /api/reports/stock.csv` | reports.read (Manager) | Export stock or movements |

## Access, security and operations

| Endpoint | Permission (roles) | Purpose |
|---|---|---|
| `GET /api/users` | users.read (Administrator, Auditor) | Users with review and stale flags |
| `POST /api/users/:id/unlock` | users.manage (Administrator), step-up | Unlock |
| `POST /api/users/:id/active` | users.manage, step-up | Enable or disable |
| `POST /api/users/:id/erase` | users.manage, step-up | Erase personal data of a disabled account |
| `GET /api/role-requests` | signed in (own unless a decider) | Role change requests |
| `POST /api/role-requests` | signed in, step-up | Request a role |
| `POST /api/role-requests/:id/decision` | role.decide, step-up, never own | Approve or decline |
| `POST /api/access-reviews/:userId` | role.review (Auditor), step-up | Confirm or revoke in the quarterly review |
| `GET /api/logs` | logs.read (Auditor) | Search the audit log |
| `GET /api/logs/verify` | logs.read | Check the hash chain |
| `GET /api/alerts` | alerts.manage (Auditor, Administrator) | Security alerts |
| `POST /api/alerts/:id/acknowledge` | alerts.manage | Acknowledge |
| `GET /api/security/trends` | alerts.manage | 14-day dashboard figures |
| `GET /api/awareness` | role.review | Phishing exercise results |
| `POST /api/awareness/campaign` | role.review, step-up | Send practice emails |
| `GET /api/backups` | backups.manage (Administrator) | Backup history |
| `POST /api/backups` | backups.manage, step-up | Queue a backup or restore test |
| `GET /api/health` | public | Liveness check |
