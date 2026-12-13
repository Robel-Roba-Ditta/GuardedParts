# Security awareness training

## Who and when

All users at joining (before receiving a role above Technician) and every year. The short version is always available in the application under **Guidance**.

## Module 1: Phishing (15 minutes)

- Warning signs: urgency, threats, unexpected attachments, look-alike addresses, requests for passwords or codes.
- GuardedParts never asks for a password or code by email.
- What to do: do not click, report to the Security Auditor.
- Exercise: show the practice page at `/caught` and discuss its three clues.

## Module 2: Passwords (10 minutes)

- Long passphrases beat short complex strings.
- One password per system; use a password manager.
- Never share, never write on the shelf.

## Module 3: Two-step sign-in (10 minutes)

- Enrol the authenticator app; store backup codes offline.
- Never read a code to a caller.
- Lost phone: use a backup code, then replace the codes and tell the Administrator.

## Module 4: Reporting an incident (10 minutes)

- Report lost devices, clicked links, unexpected stock records or sign-in alerts immediately.
- There is no punishment for reporting your own mistake.

## Check (5 questions)

1. An email says your account closes in 2 hours unless you confirm your password. What do you do?
2. A colleague asks to use your login to issue a bearing. What do you say?
3. Someone calls from "IT" asking for your 6-digit code. What do you do?
4. Where do you keep backup codes?
5. You see a stock entry in your name that you did not make. Who do you tell, and when?

Pass mark 4 of 5. Record name, date and score.

## Awareness Campaign Schedule (`REQUIRES HUMAN ACTION` — 6.3-2)

The annual awareness calendar below assigns quarterly focus topics matching the 4 training modules and simulated phishing cycles. Execution requires real staff/participant attendance and signed completion tracking.

| Quarter | Target Month | Topic | Target Audience | Delivery & Verification Mechanism | Target Metric |
|---|---|---|---|---|---|
| Q1 | January | Passwords, HIBP & Password Hygiene | All 5 roles | Training tab Module 1 + 5-question check + password manager briefing | >= 95% quiz score >= 4/5 |
| Q2 | April | Phishing Simulation #1 & URL/QR Inspection | Technicians, Storekeepers, Managers | GuardedParts simulated phishing campaign + debrief | < 10% click rate; 100% clickers briefed |
| Q3 | July | MFA, WebAuthn Passkeys & Device/Backup-Code Loss | All roles (priority: Admins & Auditors) | Training tab Module 2 + MFA recovery & backup-code drill | 100% active MFA verified |
| Q4 | October | Phishing Simulation #2 & Incident Reporting (`15-min` triage) | All roles | GuardedParts simulated phishing campaign + Module 3 IR reporting drill | >= 80% report rate; zero unescalated incidents |

## Simulated Phishing Exercise Plan (`REQUIRES HUMAN ACTION` — 6.3-2)

GuardedParts provides built-in campaign mechanics (`POST /api/awareness/campaign` on the **Users** page for the Security Auditor, generating per-user unique landing tokens and non-punitive feedback counters). Technical functionality is implemented; **human campaign execution against real participants has not been conducted yet**.

### Pre-Exercise Authorization & Safety Rules
1. Obtain written approval from operations management / course supervisor before launching a live exercise.
2. Restrict recipients strictly to authorized project participants or real organization staff (never target external addresses).
3. Publish general policy notice telling staff that periodic phishing tests occur, **without** disclosing dates, sender templates, or lures.
4. Keep simulations educational and non-punitive; never collect real passwords on the landing endpoint (`/awareness/landing`).

### Execution Procedure
1. **Launch:** Log in as Security Auditor (`sara.auditor` or `rahel.auditor`), open the **Users** / **Awareness** panel, and trigger *Send practice emails* (or verify SMTP/Mailpit delivery in staging first).
2. **Observe (7-day window):** Monitor link clicks and user-initiated incident reports to the Incident Lead (`incident-response.md`).
3. **Remediate & Debrief:** Assign refresher Module 1–3 review within 5 business days to every participant who clicked the simulated link.
4. **Record:** Complete the execution log below strictly with observed numbers from the actual campaign. Do **not** invent campaign metrics.

### Campaign & Phishing Execution Record (`REQUIRES HUMAN ACTION` — Do Not Fabricate)

| Date | Quarter / Topic | Type (Awareness / Phishing) | Facilitator | Recipients Count | Quiz Pass Rate (>=4/5) / Click Rate | Refresher Completed | Facilitator Signature |
|---|---|---|---|---|---|---|---|
| | | | | | | | |
| | | | | | | | |
