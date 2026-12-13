# Backup, disaster recovery and continuity

## Objectives

| System | RPO (data we may lose) | RTO (time to be back) |
|---|---|---|
| Database (stock, users, logs) | 1 hour | 2 hours |
| Uploaded datasheets | 1 hour (copied with every database backup) | 2 hours |
| Application and configuration | none (in git, secrets kept offline) | 1 hour |

## Schedule (automatic, `backend/src/worker.ts`)

| Job | Frequency |
|---|---|
| Full database backup and uploaded files | every 24 hours |
| Incremental (PostgreSQL 17 `pg_basebackup --incremental`) and uploaded files | every hour |
| Restore test from the offsite copy | every 7 days |
| Local disposal | backups older than 14 days (the newest chain is always kept) |
| Offsite retention lock | 30 days, compliance mode |

Administrators can start any job from the Backups page. Every job and failure is logged; a failure raises a critical alert.

## 3-2-1 and protection

| Copy | Where | Media |
|---|---|---|
| 1 | Live database | Database volume |
| 2 | `backups` volume | File storage |
| 3 | Object store with object lock (`offsite` service) | S3-compatible object storage |

- Encrypted with AES-256-GCM **before** leaving the worker (`BACKUP_KEY`). Both `worker -> db` (`verify-full` + client cert) and `worker -> offsite` (`https://offsite:9000`, `TLSv1.3`, `certs/offsite.crt` verified against `certs/ca.crt`, plain HTTP rejected) run exclusively over TLS (`backup-store.ts` also rejects non-HTTPS `OFFSITE_ENDPOINT` URLs).
- Only the worker can reach backup storage; only Administrators can start jobs.
- Each backup records the newest audit entry offsite. The next backup checks it still exists, which exposes entries deleted from the end of the log.
- The restore test fails if the offsite copy is older than the newest backup.
- **Limit of this project:** the local `offsite` SeaweedFS container runs on the same computer. For real 3-2-1 resilience (`3-3`), create an Object-Lock-enabled bucket on Backblaze B2, Cloudflare R2, or AWS S3 and set `OFFSITE_ENDPOINT`, `OFFSITE_BUCKET`, `OFFSITE_REGION`, `OFFSITE_FORCE_PATH_STYLE`, `OFFSITE_KEY`, `OFFSITE_SECRET`, and `OFFSITE_CA_FILE=` (blank to use system roots) in `.env`, then restart `worker`.
- **Datasheets** are encrypted by the application, copied with every backup, encrypted again with the backup key, and restored by the same script.

## Disaster recovery procedure

Use when the database is lost, corrupted or encrypted by an attacker.

1. Declare the incident (`incident-response.md`).
2. Make sure `.env` and `certs/` are present (from the sealed offline copy if the computer is new).
3. Run `bash scripts/restore.sh` (for staging: `bash scripts/restore.sh .env.staging guardedparts-staging`). It first rebuilds from the offsite copy into a separate volume, so a failed restore changes nothing; only then does it stop the application, keep the damaged data in a time-stamped volume, switch and start again.
4. Sign in as Auditor and press *Check integrity*. As Store Manager, spot-check stock counts.
5. Re-enter movements made after the restore point from paper slips.
6. Record the time taken and compare with the RTO.

A release that changes how data is stored is undone by restoring the backup `scripts/deploy.sh` takes first, not by rolling back the program alone.

## Test record

| Date | Test | Result |
|---|---|---|
| 13 December 2026 | Automated full backup + S3 `COMPLIANCE` Object Lock + `restore-test` + bucket lifecycle + HTTPS offsite TLS (`tests/audit/phase2_app_checks.mjs`, `test_stage2_3_s3_lifecycle.mjs`, `test_stage6_1_offsite_tls.mjs`) | Passed on live stack (`TLSv1.3` verified, plain HTTP refused, `COMPLIANCE` Object Lock blocked delete, restored `5 parts, 4 stock entries, 1 uploaded file(s)`, `Expiration.Days = 31 >= 30d`) |
| 13 December 2026 | Web/API failover & timed RTO restore drill (`tests/audit/test_stage6_5_redundancy.mjs`) | Passed: zero-downtime service when stopping `web-2` and `api-2`; offsite `restore-test` rebuild completed in **`11 s`** (versus `2 h` / `7,200 s` RTO target; hourly incrementals enforce `1 h` RPO) |
| 8 December 2026 *(prior author record)* | Restore test (`tests/e2e.mjs`), staging recovery drill (`tests/ops.sh` — 36 s), release/rollback | Recorded by project author before this audit; not yet re-run in this local staging environment |

## Redundancy

Two Nginx web/proxy replicas (`web-1`, `web-2`) run behind an L7 HTTPS edge load balancer (`lb` with `deploy/lb.conf`, `proxy_next_upstream` retries, and container health checks), and two NestJS application instances (`api-1`, `api-2`) run behind the `web` pool. Every container uses `restart: unless-stopped` and explicit health checks (`lb`, `web`, `api`, `worker`, `db`, `loki`, `grafana`). Live failover testing (`tests/audit/test_stage6_5_redundancy.mjs`) verified zero-downtime service on `https://localhost:8443` when stopping either `web-2` or `api-2`.

**Where redundancy stops (single-host boundary):** Database (`db`), worker, offsite storage, and host are single instances on one machine. A local PostgreSQL streaming standby on the same host disk would share the host's hardware failure domain and complicate `scripts/restore.sh` volume replacement without providing true cross-host HA; instead, our verified encrypted backups (`<= 1 h` RPO via hourly incremental `pg_basebackup`, **`11 s` measured offsite `restore-test`** well inside our `2 h` RTO) serve as the tested compensating control until multi-host infrastructure is provisioned. Add a dedicated standby database and secondary host if RTO ever drops below full restore duration.

## Secure disposal of media

| Item | Method |
|---|---|
| Expired local backup files | Overwritten with random data, then deleted (automatic) |
| Offsite objects | Expired automatically by the bucket lifecycle rule configured on worker startup (`max(31, BACKUP_KEEP_DAYS)` days, strictly after the 30-day Object Lock ends); objects are AES-256-GCM encrypted, so destroying `BACKUP_KEY` makes all copies unreadable (crypto-shredding) |
| SSD or flash media | Overwriting is not reliable: use the manufacturer's secure erase, then physically destroy if confidential data was stored |
| Magnetic disks | Full overwrite or degauss, then destroy |
| Record | Date, serial number, method, person, witness |
