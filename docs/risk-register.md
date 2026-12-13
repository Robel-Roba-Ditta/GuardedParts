# Risk register

Likelihood and impact: 1 (low) to 5 (high). Score = likelihood × impact. Status as of December 2026.

| ID | Risk | L | I | Score | Treatment | Owner | Status |
|---|---|---|---|---|---|---|---|
| R1 | Stolen or guessed password | 4 | 4 | 16 | MFA, lockout, breach check, rate limits | Admin | Mitigated |
| R2 | Phishing of authenticator code (TOTP can be relayed) | 3 | 4 | 12 | Training, phishing exercise, optional fingerprint/face sign-in which resists phishing | Auditor | Open: consider requiring WebAuthn for privileged roles |
| R3 | Insider falsifies stock | 3 | 4 | 12 | Append-only sealed ledger, separation of duties, alerts | Manager | Mitigated |
| R4 | Administrator of the host alters database or keys | 2 | 5 | 10 | Hash chain detects edits without the key; separate DB accounts | Auditor | Residual: someone with host and key access can rewrite the chain. The newest entry is pinned in the locked backup store each hour; an external log system would close the rest |
| R5 | Ransomware destroys data and backups | 3 | 5 | 15 | Encrypted backups, object-locked copy, restore tests | Admin | Partly: the "offsite" store is on the same computer in this project |
| R6 | Loss of the single host or database | 3 | 4 | 12 | Backups with 1 h RPO, 2 h RTO | Admin | Open: no database replica or second host |
| R7 | Encryption keys lost (backups unreadable) | 2 | 5 | 10 | Keep `.env` and `certs/` copies sealed offline | Admin | Open: procedural |
| R8 | Secrets exposed through the environment file | 2 | 5 | 10 | `.env` ignored by git, secret scan in CI | Developer | Mitigated; use a secrets manager in a real deployment |
| R9 | Vulnerable dependency | 3 | 3 | 9 | Lock files, `npm audit`, weekly CI | Developer | Monitored; moderate findings remain in test tooling only |
| R10 | Database files readable if the computer is stolen | 2 | 4 | 8 | Names, emails, secrets and log detail encrypted; require full-disk encryption (BitLocker) on the host | Admin | Open: host setting |
| R11 | Someone who knows a username keeps that account locked with wrong passwords | 3 | 3 | 9 | Rate limits per address; existing sessions are not ended; alert on every lock; administrator unlock | Admin | Accepted: the requirement asks for lockout after repeated failures |
| R14 | Automated sign-ups | 3 | 2 | 6 | Built-in proof-of-work check, email confirmation, 5 accounts per hour per address | Admin | Mitigated; add reCAPTCHA v3 keys for stronger bot scoring |
| R12 | Denial of service | 3 | 3 | 9 | Proxy and application rate limits, size limits, two instances | Admin | Partly mitigated |
| R13 | Certificates expire (825 days) | 2 | 3 | 6 | Regenerate and redeploy before expiry | Admin | Calendar reminder: March 2029 |
