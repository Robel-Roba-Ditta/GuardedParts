"""Builds the project report (what was built, how it was checked, what is still open) as a Word document.

Usage (project root):  python scripts/make-report.py
"""
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "GuardedParts - Project Report.docx"

NAVY = RGBColor(0x14, 0x23, 0x3F)
GREY = RGBColor(0x59, 0x59, 0x59)

d = Document()
sec = d.sections[0]
sec.page_width, sec.page_height = Cm(21), Cm(29.7)
sec.left_margin = sec.right_margin = Cm(2.2)
sec.top_margin = sec.bottom_margin = Cm(2.2)

st = d.styles
st["Normal"].font.name = "Calibri"
st["Normal"].font.size = Pt(10.5)
st["Normal"].paragraph_format.space_after = Pt(6)
for name, size in (("Heading 1", 17), ("Heading 2", 13), ("Heading 3", 11)):
    h = st[name]
    h.font.name = "Calibri"
    h.font.size = Pt(size)
    h.font.bold = True
    h.font.color.rgb = NAVY
    h.paragraph_format.space_before = Pt(16 if name == "Heading 1" else 10)
    h.paragraph_format.space_after = Pt(6)
    h.paragraph_format.keep_with_next = True


def shade(cell, colour):
    e = OxmlElement("w:shd")
    e.set(qn("w:val"), "clear")
    e.set(qn("w:fill"), colour)
    cell._tc.get_or_add_tcPr().append(e)


def para(text, bold=False, italic=False, colour=None, size=None, align=None):
    p = d.add_paragraph()
    r = p.add_run(text)
    r.bold, r.italic = bold, italic
    if colour:
        r.font.color.rgb = colour
    if size:
        r.font.size = Pt(size)
    if align:
        p.alignment = align
    return p


def bullets(items):
    for i in items:
        p = d.add_paragraph(style="List Bullet")
        if isinstance(i, tuple):
            r = p.add_run(i[0])
            r.bold = True
            p.add_run(" " + i[1])
        else:
            p.add_run(i)
        p.paragraph_format.space_after = Pt(2)


def table(headers, rows, widths, fills=None):
    t = d.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(headers):
        c = t.rows[0].cells[i]
        c.text = ""
        r = c.paragraphs[0].add_run(h)
        r.bold = True
        r.font.size = Pt(9.5)
        shade(c, "D9E2F3")
    t.rows[0]._tr.get_or_add_trPr().append(OxmlElement("w:tblHeader"))
    for n, row in enumerate(rows):
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            r = cells[i].paragraphs[0].add_run(str(v))
            r.font.size = Pt(9.5)
            if i == 0:
                r.bold = True
        if fills and fills[n]:
            shade(cells[len(row) - 1], fills[n])
    for row in t.rows:
        for i, c in enumerate(row.cells):
            c.width = Cm(widths[i])
            for p in c.paragraphs:
                p.paragraph_format.space_after = Pt(1)
    for i, col in enumerate(t._tbl.tblGrid.findall(qn("w:gridCol"))):
        col.set(qn("w:w"), str(int(widths[i] * 567)))
    d.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


# footer with page numbers
fp = sec.footer.paragraphs[0]
fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
fr = fp.add_run("GuardedParts project report  ·  page ")
fr.font.size = Pt(8.5)
fr.font.color.rgb = GREY
run = fp.add_run()
run.font.size = Pt(8.5)
for kind, text in (("begin", None), (None, "PAGE"), ("end", None)):
    if kind:
        e = OxmlElement("w:fldChar")
        e.set(qn("w:fldCharType"), kind)
    else:
        e = OxmlElement("w:instrText")
        e.set(qn("xml:space"), "preserve")
        e.text = text
    run._r.append(e)

# ---------------------------------------------------------------- title
para("GuardedParts", bold=True, colour=NAVY, size=30)
para("A Multi-Factor-Protected Spare Parts and Stock Tracking System", colour=NAVY, size=14)
para("Project report: what was built, how it was checked, and what is still open", italic=True, colour=GREY, size=11)
para("Computer System Security, Project One. Department of Software Engineering, Addis Ababa Science and Technology University.", colour=GREY, size=10)
para("Author: robel roba. Report date: 9 December 2026. The course deadline was 7 December 2026.", colour=GREY, size=10)

# ---------------------------------------------------------------- 1
d.add_heading("1. Summary", 1)
para(
    "GuardedParts is a working web application for tracking spare parts and stock, built so that the security "
    "requirements of the course are part of how it works rather than a layer added at the end. It runs as a set of "
    "containers on one computer and is open at https://localhost:8443."
)
table(
    ["Item", "Result"],
    [
        ["Requirements in the course specification", "85 (sections 1 to 6 and 8; the specification has no section 7)"],
        ["Tested by running checks", "70"],
        ["Met by a written policy, plan or procedure", "11"],
        ["Partly met (something is still open)", "4"],
        ["Failed", "0"],
        ["Automated checks, latest run (8 December 2026)", "18 unit tests, 76 system and attack checks, 9 browser and accessibility checks, 8 operations checks: all passed"],
        ["Size", "About 5,000 lines of application and test code, 56 API routes, 17 database tables, 13 documents"],
    ],
    [6.2, 10.4],
)
para("The four requirements that are not fully met all depend on something outside the code:", bold=True)
bullets([
    ("3-3 Offsite backup.", "The \"offsite\" copy is on the same computer. It needs storage in another place."),
    ("5.1-2 Peer review.", "No person other than the author has reviewed the code."),
    ("5.2-4 Pipeline.", "The security checks are written as a GitHub workflow, but it has never run on GitHub."),
    ("6.1-3 Contact list.", "The incident contact table uses demonstration accounts and has no phone numbers."),
])
para(
    "Section 6 lists these and every other limit in detail, with what it would take to close each one."
)

# ---------------------------------------------------------------- 2
d.add_heading("2. What was built", 1)
d.add_heading("2.1 The application", 2)
para(
    "A store runs on five job roles. Technicians find parts and ask for them. Storekeepers issue approved parts, "
    "receive deliveries and ask for stock corrections. Store Managers approve requests and corrections, add parts and "
    "export reports. System Administrators manage accounts and backups. Security Auditors read the audit log, check its "
    "integrity, handle alerts and review who has access to what."
)
table(
    ["Screen", "Who sees it", "What it does"],
    [
        ["Sign-in, register, forgot password, lost authenticator", "Everyone", "Password, then authenticator code or fingerprint/face; email confirmation; recovery with email plus a second factor"],
        ["Today", "Everyone", "Dashboard: low stock, open requests, a rack map of the store, recent movements"],
        ["Parts and bin card", "Technician, Storekeeper, Manager", "Search parts, stock per bin, sealed movement history, datasheet upload; managers add and edit parts"],
        ["Requests", "Technician, Storekeeper, Manager", "Technicians ask, managers approve, storekeepers issue; stock corrections follow the same path"],
        ["Reports", "Manager", "Stock and movement summaries with CSV export (spreadsheet formulas neutralised)"],
        ["Users and Role changes", "Administrator, Auditor (all roles can ask)", "Create, disable, unlock accounts; role requests with separation of duties; 90-day access review; phishing exercise; erase personal data"],
        ["Audit log", "Auditor only", "Search, filter and verify the tamper-evident log"],
        ["Alerts", "Auditor, Administrator", "Lockouts, privilege grants, repeated denials, tampering, configuration change, backup failure; 14-day trend"],
        ["Backups", "Administrator", "Run and watch full and incremental backups and restore tests"],
        ["Account", "Everyone", "Profile, password change, authenticator and passkeys, backup codes, devices and sessions"],
        ["Guidance", "Everyone", "Plain-language security guidance for users"],
    ],
    [4.0, 3.8, 8.8],
)
para(
    "The interface was redesigned late in the project after the first version was rejected as dated. It now has a "
    "sidebar layout, a dashboard with a rack map, a split-screen sign-in, a light and a dark theme, and works on a phone. "
    "Forms check every field as the person types and keep the submit button disabled until the form is valid, with the "
    "reason shown. Accessibility was checked with an automated tool and the keyboard works throughout; a skip link and "
    "visible focus are present."
)

d.add_heading("2.2 How it is put together", 2)
table(
    ["Part", "Technology", "Notes"],
    [
        ["Web interface", "React 19, Vite 7, Tailwind v4, lucide icons, Geist font", "Native components; no token or secret is kept in browser storage (only the light/dark choice)"],
        ["API", "NestJS 11, Prisma 6, zod, PostgreSQL 17", "Every request body checked against a strict schema; parameterised queries only"],
        ["Proxy", "Nginx", "TLS 1.2/1.3, HTTP redirect, security headers, rate limits, failover between two API instances"],
        ["API instances", "Two copies of the same container", "Either one can serve all requests; the proxy talks to them over mutual TLS"],
        ["Database", "PostgreSQL 17 with TLS", "Separate accounts for the application, migrations and the log; log tables are append-only"],
        ["Backup worker", "Same code base, own container", "Backups, restore tests, retention purge, disposal; the only service that can reach backup storage"],
        ["Offsite store", "SeaweedFS (S3-compatible) with object lock", "Holds encrypted backups that cannot be deleted for 30 days (compliance mode)"],
        ["Test mailbox", "Mailpit", "Receives verification, reset and alert emails at http://localhost:8025"],
    ],
    [3.0, 5.6, 8.0],
)

d.add_heading("2.3 Security controls, by area of the specification", 2)
d.add_heading("Access and identity (section 1)", 3)
bullets([
    ("Roles and least privilege.", "Five roles and 18 named permissions in one table; every route is denied unless a permission allows it. Role changes follow a request-and-approve workflow where nobody decides a change that concerns them and privileged roles need the Auditor. Access is reviewed every 90 days."),
    ("Registration.", "Name, username, email and password only. Email must be confirmed before sign-in. A built-in proof-of-work check stops automated sign-ups without a third party; reCAPTCHA v3 is used instead when keys are set."),
    ("Passwords.", "At least 12 characters with upper and lower case, a number and a symbol; common words and the person's own name rejected; checked against the Have I Been Pwned breach list; stored with Argon2id. The form shows each rule live."),
    ("Lockout and rate limits.", "Five wrong passwords lock the account for 15 minutes; an administrator can unlock it. Attempts are reserved atomically so parallel guessing cannot get extra tries. Limits are kept in the database and at the proxy, and the message says how many minutes to wait."),
    ("Sessions.", "Random opaque tokens (only hashes stored) in HttpOnly, Secure, SameSite=Strict cookies; ten-minute access token with a rotating refresh token and reuse detection; 15-minute idle and 8-hour absolute limits with a warning; revoked on logout, password change and role change; CSRF token plus origin check."),
    ("Multi-factor.", "The password step opens a session that can do nothing except finish the second factor. Every account needs an authenticator app (each code usable once); fingerprint or face (WebAuthn) is also supported. Eight one-time backup codes; the second factor is reset only through an email link plus verification. Sensitive actions ask for a fresh code."),
])
d.add_heading("Audit and monitoring (section 2)", 3)
bullets([
    ("What is logged.", "Authentication, access and data events with user, time, address, action and result; file downloads, exports and administrator actions; service start, stop and configuration changes and failures."),
    ("Protection of the log.", "Entry details are encrypted with AES-256-GCM. Each entry is chained to the one before with a keyed hash, the tables refuse updates and deletes, and the newest entry is pinned in the locked backup store each hour so deleting the end of the log is detected. Only the Auditor can read it."),
    ("Central store and retention.", "All instances and the worker write one log table with search and a dashboard; entries are kept 365 days and purged without breaking the chain."),
    ("Alerts.", "Raised on lockouts, privilege grants, repeated denials, tampering, configuration change and backup failure; emailed to the Auditor and escalated to Administrators after 30 minutes."),
])
d.add_heading("Backup and recovery (sections 3 and 6.2)", 3)
bullets([
    "Daily full and hourly incremental backups of the database and the uploaded datasheets, encrypted before they leave the worker.",
    "Targets: recover within 2 hours (RTO) with at most 1 hour of data lost (RPO). A recovery drill that destroyed the parts table and an uploaded file recovered 7 parts, 8 stock entries, 7 users and the file in 36 seconds.",
    "A restore test runs automatically every week; scripts/restore.sh rebuilds into a separate volume first and keeps a safety copy, so a failed restore changes nothing.",
    "Expired backups are overwritten and deleted; a disposal procedure covers physical media.",
])
d.add_heading("Application and data protection (section 4)", 3)
bullets([
    "Input checked on the server for every request; stock cannot go negative; uploads accepted by content (PNG, JPEG, PDF), 2 MB, stored under a server-chosen name; CSV formula injection blocked; content security policy against script injection.",
    "Errors show a reference number only; the stack trace goes to the log with the same reference.",
    "Security headers (HSTS, CSP, nosniff, frame and referrer policy).",
    "Names and email addresses are encrypted in the database (emails in a form that still allows lookup), as are secrets, log details and files. A data classification with controls per class, a masking script for test data, and a retention table with an erase-personal-data action.",
    "Authenticated API with a documented reference (docs/api.md); only the proxy and the test mailbox ports are open on the computer.",
])
d.add_heading("Delivery (section 5)", 3)
bullets([
    "Secure-development guidance mapped to the OWASP Top 10; secrets generated per install and kept out of git (startup fails without them).",
    "Static analysis (Semgrep), secret scan (Gitleaks), dependency scan (npm audit) and a dynamic scan (OWASP ZAP baseline) all run from tests/ops.sh and are written into a GitHub workflow.",
    "A separate staging stack on other ports where every test runs; lock files, npm ci and base images pinned by digest.",
    "scripts/deploy.sh takes a verified backup, releases, checks health and rolls back by itself on failure; scripts/rollback.sh goes back to the previous images.",
])
d.add_heading("Governance (sections 6 and 8)", 3)
bullets([
    "Incident response plan (roles, detect, contain, eradicate, recover, review), recovery objectives, a user training guide and a phishing exercise built into the Users screen.",
    "Compliance summary of Proclamation 1321/2024 (personal data) and 958/2016 (computer crime), a security and acceptable-use policy, a review and audit calendar, a risk register with 14 risks and a change-management procedure.",
])

d.add_heading("2.4 Documents delivered", 2)
table(
    ["File (in docs/ unless stated)", "Contents"],
    [
        ["GuardedParts - Requirements.docx (project root)", "The approved plan: idea, scope, design, requirement coverage"],
        ["GuardedParts - Requirement Mapping.docx and requirement-mapping.md", "Every one of the 85 requirements, where it lives, its evidence and its status"],
        ["GuardedParts - Project Report.docx", "This report"],
        ["access-control.md, security-policy.md, data-classification.md", "Roles and approval rules; policy and acceptable use; data classes and retention"],
        ["backup-and-recovery.md, incident-response.md, training.md", "RPO/RTO, schedule, recovery steps, drill record; incident plan; user training"],
        ["secure-development.md, code-review.md, compliance.md, risk-register.md", "OWASP mapping; AI review record and empty human review table; laws, audit calendar, change management; 14 risks"],
        ["pentest-report.md, api.md", "Self-assessment and attacks tried; API reference"],
        ["test-results/ and screenshots/", "Raw results of the latest runs; 13 screens"],
        ["README.md (project root)", "How to start, demo accounts, settings, how to test"],
    ],
    [7.4, 9.2],
)

# ---------------------------------------------------------------- 3
d.add_heading("3. How it was checked", 1)
table(
    ["Check", "What it covers", "Result"],
    [
        ["Unit tests (Jest)", "Password, access, integrity and input rules", "18 of 18 passed"],
        ["System and attack checks (tests/e2e.mjs)", "Each requirement driven through the running system on the staging copy: sign-in, MFA, sessions, roles, log integrity, backups, restore, failover, injection, uploads, TLS", "76 of 76 passed"],
        ["Browser checks (tests/ui.mjs)", "Real browser (Edge via Playwright): forms, disabled submit button, full registration, script injection, content security policy, accessibility scan (axe)", "9 of 9 passed"],
        ["Operations (tests/ops.sh)", "Unit tests, npm audit, Semgrep, Gitleaks, release, rollback, disaster drill, ZAP baseline", "8 of 8 passed (ZAP: 0 failures, 5 accepted warnings)"],
    ],
    [4.4, 8.6, 3.6],
)
para(
    "Mapping status is worked out from this evidence: a requirement is marked Tested only when checks tagged with its "
    "number passed. The 11 Documented requirements are written procedures that cannot be run as code. The tests ran "
    "against a separate staging copy, then the same code was released to the main stack with scripts/deploy.sh and "
    "smoke-tested there (sign-in with password and authenticator code, names read correctly, all six accounts encrypted, "
    "a full backup and restore)."
)
para("Problems found and fixed during checking", bold=True)
bullets([
    "An independent AI code review found ten weaknesses (parallel password guessing, rate-limit races, backup-code sign-in counted as a fresh code, an administrator able to disable the Auditor, revoked access restorable through a waiting request, direct edits of stock figures and of the newest log entries going unnoticed, offsite listing stopping after 1,000 objects, and two ways a restore or release could leave the system damaged). All were fixed.",
    "Testing found requests failing for about ten seconds when an API instance restarted, accessibility contrast failures, and registration locking out an honest person still choosing a password. All were fixed or, for the restart window, documented.",
])

# ---------------------------------------------------------------- 4
d.add_heading("4. Changes from the approved plan", 1)
table(
    ["Item", "Approved plan", "What was done and why"],
    [
        ["Registration bot check", "reCAPTCHA v3", "A built-in proof-of-work check, with reCAPTCHA v3 used when keys are added. It needs no outside service or account. The approved document was reworded to say so. The proof-of-work check makes mass sign-up costly but cannot prove that a person is present"],
        ["Interface libraries", "shadcn components, TanStack Query/Table, Recharts", "Plain React components, hand-built tables and SVG charts. Same screens and behaviour, fewer dependencies"],
        ["Names and emails", "Protected like other personal data", "Encrypted in the database after the first review, with emails searchable. Added late; the same release encrypted names already stored"],
        ["Uploaded datasheets", "Not stated", "Added to every backup and restore after review found they were missed"],
        ["Deadline", "7 December 2026", "Passed. Tell your instructor"],
    ],
    [3.4, 4.2, 9.0],
)

# ---------------------------------------------------------------- 5
d.add_heading("5. Status of every requirement section", 1)
table(
    ["Section", "Topic", "Count", "Tested", "Documented", "Partial"],
    [
        ["1.1 to 1.5", "Roles, registration, passwords, sessions, MFA", "28", "28", "0", "0"],
        ["2.1 to 2.5", "Audit logging, protection, monitoring, alerts", "12", "12", "0", "0"],
        ["3", "Backup and recovery", "7", "6", "0", "1"],
        ["4.1 to 4.5", "Input, errors, headers, data protection, API", "15", "14", "1", "0"],
        ["5.1 to 5.3", "Secure development and testing", "10", "6", "2", "2"],
        ["6.1 to 6.3", "Incident response, continuity, awareness", "8", "4", "3", "1"],
        ["8", "Compliance and governance", "5", "0", "5", "0"],
        ["Total", "", "85", "70", "11", "4"],
    ],
    [2.4, 6.4, 1.6, 1.8, 2.4, 2.0],
)
para(
    "These counts were taken from the generated mapping. The status of each individual requirement is in the mapping document.",
    italic=True, colour=GREY, size=9.5,
)

# ---------------------------------------------------------------- 6
d.add_heading("6. What is still open", 1)
para(
    "This section is the honest list. Nothing here is hidden in the mapping; these are the same facts in one place, "
    "ranked by how much they matter.",
)

d.add_heading("6.1 Requirements not fully met", 2)
table(
    ["ID", "What is missing", "Why it is not closed", "What closes it", "Who"],
    [
        ["3-3", "A genuinely offsite, immutable backup copy", "The locked object store runs on the same computer as the live system, so losing or encrypting the computer loses both. The lock and the encryption work; the location does not satisfy the 3-2-1 rule", "Point OFFSITE_ENDPOINT at an HTTPS S3 service in another place (a cloud bucket with object lock), restart, and repeat the disaster drill. Or state it as an accepted limit of a student project", "You (needs a cloud account)"],
        ["5.1-2", "Security-focused peer review by a person", "Only an AI agent reviewed the code, and the project rules say that is not a substitute", "A classmate reads backend/src with the checklist in .github/pull_request_template.md and signs the table in docs/code-review.md", "A classmate"],
        ["5.2-4", "Security checks running in a CI/CD pipeline", ".github/workflows/ci.yml exists (build, tests, Semgrep, Gitleaks, npm audit, ZAP) but has never run on GitHub; its steps were run locally", "Push the repository to GitHub, let the workflow run, fix anything that differs from the local run, and keep the green result as evidence. Nothing has been pushed anywhere", "You (needs a repository)"],
        ["6.1-3", "Real contact lists and escalation numbers", "The table uses the demonstration accounts and has no phone numbers; no reliable national contact number could be verified", "Replace with real people and phone numbers in docs/incident-response.md; confirm the INSA and Communications Authority contacts", "You"],
    ],
    [1.3, 3.2, 4.8, 5.3, 2.0],
    fills=["FFF2CC"] * 4,
)
para("After closing any of these, update its entry in scripts/make-mapping.py and run python scripts/make-mapping.py.", italic=True, colour=GREY, size=9.5)

d.add_heading("6.2 Met, but with a limit you should know about", 2)
table(
    ["ID", "Limit"],
    [
        ["1.2-2", "Email is delivered only to the local test mailbox. The requirement allows email or phone; real use needs an SMTP provider."],
        ["1.2-3", "The proof-of-work check raises the cost of bots but cannot prove a human. reCAPTCHA v3 does, and is supported once keys are added."],
        ["1.2-5", "Fingerprint or face sign-in was tested with a virtual authenticator, not on real hardware such as Windows Hello. Try it once. It also needs the local certificate authority imported into the browser."],
        ["1.3-1", "If the breached-password service cannot be reached, only the local rules apply and a warning is logged."],
        ["1.3-4", "The certificate is issued by a local authority, so browsers warn until it is imported. It expires in about 825 days (March 2029)."],
        ["2.3-1", "Time, user, action and address in the log stay readable so it can be searched; only the detail is encrypted."],
        ["2.3-2", "Someone who holds both the database superuser and the log key could rewrite the log chain. Pinning the newest entry offsite narrows this; an external log system would close it."],
        ["2.4-1", "The central log is a built-in table, not a commercial SIEM."],
        ["2.5-2", "Alert emails go to the local test mailbox, so nobody is actually paged."],
        ["3-2", "The link to the local object store is plain HTTP, carrying files that are already encrypted."],
        ["3-7", "Physical destruction of media is a written procedure that nobody has carried out."],
        ["4.4-1", "Usernames and stock records are not encrypted column by column; they rely on full-disk encryption of the computer (BitLocker), which you must turn on."],
        ["5.2-2", "Moderate findings remain in the test tool (Jest) only; nothing shipped to users is affected."],
        ["5.2-3", "The penetration test was done by the author with an AI assistant, so it is a self-assessment, not an independent test."],
        ["6.2-3", "Only the application tier is redundant. The database, proxy and computer are single points of failure; recovery relies on backups. A restarted instance needs about ten seconds to rejoin, and requests can fail if the other instance stops in that window."],
        ["8-1", "The legal summary comes from secondary sources, not the official gazette text. Check it before relying on it."],
        ["8-3", "The review and audit calendar is defined, but periodic reviews only happen as time passes."],
    ],
    [1.6, 15.0],
)

d.add_heading("6.3 Open risks (from the risk register)", 2)
table(
    ["Risk", "Why it remains", "Suggested next step"],
    [
        ["R2 Phishing of authenticator codes", "A code typed into a fake site can be relayed. Fingerprint or face sign-in resists this but is optional", "Require WebAuthn for Manager, Administrator and Auditor roles"],
        ["R4 Host administrator alters data and keys", "Someone with the computer and the keys can rewrite history", "Send log entries to an external system the administrator cannot reach"],
        ["R5 Ransomware reaches backups", "The locked store shares the computer, see 3-3", "Offsite storage in another place"],
        ["R6 Loss of the single computer or database", "No standby database or second host", "Add a replica and second host if the 2-hour recovery target tightens"],
        ["R7 Encryption keys lost", "Procedural: if .env or certs/ are lost, names, emails, logs and backups cannot be read", "Keep sealed offline copies of .env and certs/"],
        ["R10 Stolen computer exposes database files", "Needs a host setting", "Turn on BitLocker"],
        ["R11 Someone keeps a known account locked", "Accepted: lockout is a requirement", "Administrator unlock; every lock raises an alert"],
        ["R12 Denial of service", "Partly mitigated by limits and two instances; never load-tested", "Load test and add upstream protection"],
    ],
    [4.3, 6.4, 5.9],
)

d.add_heading("6.4 What has not been tested", 2)
bullets([
    "An independent penetration test, active ZAP attacks, load or denial-of-service testing.",
    "Real devices: fingerprint or face on hardware, phones, and browsers other than Edge/Chromium.",
    "Real email delivery and real alert paging.",
    "The GitHub pipeline.",
    "The host computer, Docker and the operating system, and physical security.",
    "Phishing of real people: the built-in exercise has only been run against demo accounts.",
    "The periodic reviews, recovery drills and access reviews the policies promise; they can only be shown over time.",
])

d.add_heading("6.5 Before any real use", 2)
bullets([
    "Delete the demonstration accounts and seed data; the five demo users share one password kept in .env.",
    "Regenerate hana.manager's authenticator and backup codes. They were set up during testing and are written in MY-SIGN-IN.txt, which must never leave your computer.",
    "Confirm your own account (zealte) through the test mailbox at http://localhost:8025, or create a fresh account.",
    "Switch on BitLocker, set up real email, trust the certificate authority, and keep offline copies of .env and certs/.",
    "The main stack was released with a script update that removed the old images, so this one release cannot be rolled back automatically. The next release restores that ability.",
    "Do not commit or share .env, .env.staging, certs/ or MY-SIGN-IN.txt. They are excluded from git.",
])

d.add_heading("6.6 Small housekeeping", 2)
bullets([
    "The staging copy was stopped, not deleted. docker compose -p guardedparts-staging --env-file .env.staging down -v removes it.",
    "C:\\Users\\DELL\\.wslconfig limits Docker to 4 GB of memory. It was added with your agreement; delete it to undo.",
    "Everything is committed under the name robel roba. Nothing was pushed.",
])

# ---------------------------------------------------------------- 7
d.add_heading("7. How to run, check and rebuild", 1)
table(
    ["Task", "Command (project root, Git Bash)"],
    [
        ["First start", "bash scripts/setup.sh   then   docker compose up -d --build"],
        ["Open the application", "https://localhost:8443 (test mailbox: http://localhost:8025)"],
        ["Unit tests", "cd backend && npm test"],
        ["Full test chain on a staging copy", "bash tests/ops.sh"],
        ["Browser checks", "node tests/ui.mjs"],
        ["Release with verified backup and rollback", "bash scripts/deploy.sh"],
        ["Restore after a disaster", "bash scripts/restore.sh"],
        ["Rebuild the mapping document", "python scripts/make-mapping.py"],
        ["Rebuild this report", "python scripts/make-report.py"],
    ],
    [6.0, 10.6],
)

d.save(OUT)
print(OUT)
