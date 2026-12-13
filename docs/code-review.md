# Code review record

How code is reviewed: the checklist in `.github/pull_request_template.md`, applied to every security-relevant change.

## Review 1: independent AI code review (December 2026)

A second AI agent, given the code without the author's conclusions, reviewed the backend and operations scripts. This is not a substitute for a review by a person.

| Finding | Fix |
|---|---|
| Parallel wrong guesses could all be answered before the account locked | Each attempt is reserved atomically before it is judged |
| Rate limits could be exceeded by simultaneous requests | Counting and recording happen under a database lock |
| A backup-code sign-in counted as a fresh authenticator code | Only an authenticator code grants step-up freshness |
| An administrator could disable the Security Auditor | Refused; disabling privileged accounts raises an alert |
| A waiting role request could restore access an audit had just revoked | Reviews close waiting requests; approval requires the role to be unchanged |
| A stock figure edited directly in the database went unnoticed | Compared with the sealed ledger, alert on mismatch |
| Deleting the newest log entries left the chain valid | The newest entry is pinned in the locked backup store |
| Offsite listing stopped after 1000 objects | All pages are read |
| A failed restore could destroy the current data | Restores into a separate volume first and keeps a safety copy |
| A failed release could leave the service down | Rolls back to the last healthy images |

## Review 2: peer review by a person

**Not done yet.** Requirement 5.1-2 asks for it. Ask a classmate to go through the checklist with `backend/src` open, then fill this in.

| Reviewer | Date | Files reviewed | Findings | Signature |
|---|---|---|---|---|
| | | | | |
