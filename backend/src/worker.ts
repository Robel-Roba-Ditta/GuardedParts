import 'reflect-metadata';
import type { BackupRun } from '@prisma/client';
import { randomBytes } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { DIR, Entry, backupKey, ensureBucket, read, rebuild, run, store } from './backup-store';
import { Audit, Db, Mailer, pushToLoki } from './core';
import { encrypt, sha256 } from './crypto';

const db = new Db();
const audit = new Audit(db, new Mailer());

const HOUR = 3_600_000;
const days = (name: string, fallback: number) => Number(process.env[name] ?? fallback) * 24 * HOUR;
const KEEP_BACKUPS = days('BACKUP_KEEP_DAYS', 14);
const KEEP_LOGS = days('LOG_RETENTION_DAYS', 365);

const pgArgs = () => ['-h', process.env.PGHOST!, '-U', process.env.PGUSER!];

const lastBackup = () =>
  db.backupRun.findFirst({ where: { status: 'ok', type: { in: ['full', 'incremental'] } }, orderBy: { id: 'desc' } });

/** Compares the log with the newest entry recorded offsite by the previous backup. */
async function checkLogHead(file: string) {
  const { logHead } = JSON.parse((await read(`${file}.json`)).toString()) as Entry;
  // Entries older than the retention period are removed legitimately.
  if (!logHead || Date.now() - Date.parse(logHead.at) >= KEEP_LOGS) return;
  const row = await db.auditLog.findUnique({ where: { id: logHead.id } });
  if (row?.hash !== logHead.hash)
    await audit.alert(
      'log-tampering',
      'critical',
      `Audit entry ${logHead.id}, recorded offsite with backup ${file}, is missing or changed.`,
    );
}

async function backup(job: BackupRun) {
  const work = await mkdtemp(join(tmpdir(), 'bk-'));
  try {
    const data = join(work, 'data');
    const args = [...pgArgs(), '-D', data, '--checkpoint=fast'];
    const previous = await lastBackup();
    if (previous?.file) await checkLogHead(previous.file).catch((e) => console.error('Log head check failed', e));
    const head = await db.auditLog.findFirst({ orderBy: { id: 'desc' } });
    let parent = job.type === 'incremental' ? previous : null;
    if (parent) {
      // After a restore the server cannot continue the old chain; start a new one instead of failing.
      await run('pg_basebackup', [...args, `--incremental=${join(DIR, `${parent.file}.manifest`)}`]).catch(async () => {
        parent = null;
        await rm(data, { recursive: true, force: true });
      });
    }
    const type = parent ? 'incremental' : 'full';
    if (!parent) await run('pg_basebackup', args);
    const tar = join(work, 'backup.tar.gz');
    await run('tar', ['-czf', tar, '-C', data, '.']);
    const sealed = encrypt(await readFile(tar), backupKey()); // encrypted before it leaves this container
    const file = `${new Date().toISOString().replace(/[:.]/g, '-')}-${type}.enc`;
    const logHead = head ? { id: head.id, hash: head.hash, at: head.at.toISOString() } : undefined;
    const filesTar = join(work, 'uploads.tar.gz');
    await run('tar', ['-czf', filesTar, '-C', process.env.UPLOAD_DIR!, '.']);
    const sealedFiles = encrypt(await readFile(filesTar), backupKey());
    const uploads = { file: `${file}.files`, sha256: sha256(sealedFiles) };
    const offsite = await store(
      { file, type, parent: parent?.file ?? null, sha256: sha256(sealed), logHead, uploads },
      sealed,
      sealedFiles,
    );
    await copyFile(join(data, 'backup_manifest'), join(DIR, `${file}.manifest`));
    return {
      type,
      parentId: parent?.id ?? null,
      file,
      sha256: sha256(sealed),
      size: sealed.length,
      offsite,
      message: offsite ? 'Stored locally and offsite' : 'Stored locally only',
    };
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

/** Rebuilds the newest backup chain from the offsite copy, starts it and queries it. */
async function restoreTest() {
  const work = await mkdtemp(join(tmpdir(), 'restore-'));
  const out = join(work, 'combined');
  let started = false;
  try {
    const { count, newest, files } = await rebuild(work, out);
    const latest = (await lastBackup())?.file;
    if (latest && newest < latest) throw new Error(`The offsite copy is behind: newest is ${newest}, expected ${latest}`);
    await run('chmod', ['700', out]);
    await writeFile(join(out, 'pg_hba.conf'), 'local all all trust\n');
    await run('pg_ctl', [
      '-D',
      out,
      '-w',
      '-l',
      join(work, 'pg.log'),
      '-o',
      `-p 5499 -k ${work} -c listen_addresses= -c summarize_wal=off`,
      'start',
    ]);
    started = true;
    const { stdout } = await run('psql', [
      '-h',
      work,
      '-p',
      '5499',
      '-U',
      process.env.PG_SUPERUSER ?? 'postgres',
      '-d',
      process.env.PGDATABASE!,
      '-tAc',
      'SELECT (SELECT count(*) FROM "Part"), (SELECT count(*) FROM "StockEntry"), (SELECT count(*) FROM "AuditLog")',
    ]);
    const [parts, entries, logs] = stdout.trim().split('|');
    return {
      message: `Restored ${count} backup(s): ${parts} parts, ${entries} stock entries, ${logs} log entries, ${files} uploaded file(s)`,
    };
  } finally {
    if (started) await run('pg_ctl', ['-D', out, '-m', 'immediate', 'stop']).catch(() => undefined);
    await rm(work, { recursive: true, force: true });
  }
}

async function processQueue() {
  const job = await db.backupRun.findFirst({ where: { status: 'queued' }, orderBy: { id: 'asc' } });
  if (!job) return;
  await db.backupRun.update({ where: { id: job.id }, data: { status: 'running' } });
  try {
    const result = job.type === 'restore-test' ? await restoreTest() : await backup(job);
    await db.backupRun.update({ where: { id: job.id }, data: { ...result, status: 'ok', finishedAt: new Date() } });
    await audit.record({ category: 'backup', action: job.type === 'restore-test' ? 'restore.test' : `backup.${job.type}`, detail: result });
  } catch (e) {
    const message = String((e as { stderr?: string }).stderr || (e as Error).message).slice(0, 500);
    await db.backupRun.update({ where: { id: job.id }, data: { status: 'failed', message, finishedAt: new Date() } });
    await audit.record({ category: 'backup', action: `backup.${job.type}`, result: 'failed', detail: { message } });
    await audit.alert('backup-failure', 'critical', `A ${job.type} job failed (job ${job.id}).`);
  }
}

async function schedule() {
  const due = async (type: string, every: number) => {
    const last = await db.backupRun.findFirst({ where: { type }, orderBy: { id: 'desc' } });
    return !last || Date.now() - last.createdAt.getTime() >= every;
  };
  if (await due('full', 24 * HOUR)) await db.backupRun.create({ data: { type: 'full' } });
  else if (await due('incremental', HOUR)) await db.backupRun.create({ data: { type: 'incremental' } });
  else if (await due('restore-test', 7 * 24 * HOUR)) await db.backupRun.create({ data: { type: 'restore-test' } });
}

/** Overwrite before unlinking. Media end-of-life is covered in docs/backup-and-recovery.md. */
async function shred(path: string) {
  const s = await stat(path).catch(() => null);
  if (!s) return;
  await writeFile(path, randomBytes(s.size));
  await rm(path);
}

async function housekeeping() {
  const newestFull = await db.backupRun.findFirst({ where: { status: 'ok', type: 'full' }, orderBy: { id: 'desc' } });
  const old = await db.backupRun.findMany({
    where: { status: 'ok', file: { not: null }, id: { lt: newestFull?.id ?? 0 }, createdAt: { lt: new Date(Date.now() - KEEP_BACKUPS) } },
  });
  for (const b of old) {
    for (const suffix of ['', '.manifest', '.json', '.files']) await shred(join(DIR, `${b.file}${suffix}`));
    await db.backupRun.update({ where: { id: b.id }, data: { status: 'disposed' } });
    await audit.record({ category: 'backup', action: 'backup.disposed', detail: { file: b.file } });
  }
  await db.rateHit.deleteMany({ where: { at: { lt: new Date(Date.now() - 24 * HOUR) }, NOT: { key: { startsWith: 'config:' } } } });
  await db.session.deleteMany({ where: { expiresAt: { lt: new Date(Date.now() - 7 * 24 * HOUR) } } });
  await db.emailToken.deleteMany({ where: { expiresAt: { lt: new Date(Date.now() - 24 * HOUR) } } });

  // Log retention: remove the oldest entries and remember where the chain now starts.
  const last = await db.auditLog.findFirst({ where: { at: { lt: new Date(Date.now() - KEEP_LOGS) } }, orderBy: { id: 'desc' } });
  if (last) {
    await db.$transaction([
      db.$executeRaw`SELECT set_config('guardedparts.retention', 'on', true)`,
      db.chainAnchor.upsert({ where: { id: 1 }, create: { id: 1, hash: last.hash }, update: { hash: last.hash } }),
      db.auditLog.deleteMany({ where: { id: { lte: last.id } } }),
    ]);
    await audit.record({ category: 'system', action: 'logs.retention', detail: { upTo: last.id } });
  }
}

async function checkEscalations() {
  const normMins = Math.max(0.01, Number(process.env.ALERT_ESCALATE_MINUTES || 30));
  const critMins = Math.max(0.01, Number(process.env.ALERT_ESCALATE_CRITICAL_MINUTES || Math.min(15, normMins)));
  const normCutoff = new Date(Date.now() - normMins * 60_000);
  const critCutoff = new Date(Date.now() - critMins * 60_000);
  const waiting = await db.alert.findMany({
    where: {
      acknowledgedAt: null,
      escalatedAt: null,
      OR: [
        { severity: 'critical', at: { lt: critCutoff } },
        { severity: { not: 'critical' }, at: { lt: normCutoff } },
      ],
    },
  });
  for (const a of waiting) {
    await audit.escalate(a);
    await db.alert.update({ where: { id: a.id }, data: { escalatedAt: new Date() } });
  }
}

async function shipAuditToLoki() {
  const lokiUrl = process.env.LOKI_URL?.trim();
  if (!lokiUrl) return;
  const cursorFile = process.env.LOKI_CURSOR_FILE?.trim() || '/loki-state/audit.cursor';
  let cursor = Number(await readFile(cursorFile, 'utf8').catch(() => '0')) || 0;
  for (let batch = 0; batch < 40; batch++) {
    const rows = await db.auditLog.findMany({ where: { id: { gt: cursor } }, orderBy: { id: 'asc' }, take: 200 });
    if (!rows.length) break;
    await pushToLoki(
      lokiUrl,
      'guardedparts-audit',
      'audit-db',
      rows.map((r) => ({
        at: r.at,
        labels: { category: r.category, result: r.result },
        payload: {
          id: r.id,
          at: r.at.toISOString(),
          category: r.category,
          action: r.action,
          result: r.result,
          username: r.username,
          ip: r.ip,
          hash: r.hash,
        },
      })),
    );
    cursor = rows[rows.length - 1].id;
    await mkdir(dirname(cursorFile), { recursive: true });
    await writeFile(cursorFile, String(cursor));
    if (rows.length < 200) break;
  }
}

async function main() {
  backupKey();
  await db.$connect();
  await db.backupRun.updateMany({ where: { status: 'running' }, data: { status: 'failed', message: 'Worker restarted' } });
  await audit.record({ category: 'system', action: 'worker.startup' });
  await ensureBucket();
  let tick = 0;
  for (;;) {
    try {
      if (tick % 12 === 0) {
        await schedule();
        await housekeeping();
      }
      await checkEscalations();
      await shipAuditToLoki().catch((e) => console.error('Loki ship failed:', (e as Error).message));
      await processQueue();
    } catch (e) {
      console.error(e);
    }
    tick++;
    await new Promise((r) => setTimeout(r, 5000));
  }
}

void main();
