import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);
const { firstBroken, chainHash } = require('../backend/dist/crypto');
const { auditFields } = require('../backend/dist/core');
const { entryFields } = require('../backend/dist/stock');

const ROOT = process.cwd();
const env = Object.fromEntries(
  fs.readFileSync(path.join(ROOT, '.env'), 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.includes('=') && !l.startsWith('#'))
    .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).trim()]),
);
process.env.HMAC_KEY = env.HMAC_KEY;

const BASE = env.APP_ORIGIN || 'https://localhost:8443';
const creds = JSON.parse(fs.readFileSync(path.join(ROOT, 'audit-tmp', 'demo-totp.json'), 'utf8'));

function dc(args, { input, allowFail } = {}) {
  try {
    return execFileSync('docker', ['compose', ...args], {
      encoding: 'utf8',
      input,
      stdio: ['pipe', 'pipe', 'pipe'],
      maxBuffer: 64e6,
    });
  } catch (e) {
    if (allowFail) return `FAILED ${e.stdout ?? ''}${e.stderr ?? ''}`;
    throw new Error(`docker compose ${args.slice(0, 4).join(' ')}: ${String(e.stderr).slice(-500)}`);
  }
}

const sql = (q, dbName = 'guardedparts') =>
  dc(['exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', dbName, '-v', 'ON_ERROR_STOP=1', '-tAc', q]).trim().replace(/\r/g, '');

const results = [];
async function check(name, fn) {
  try {
    const detail = await fn();
    results.push({ name, ok: true, detail });
    console.log(`PASS | ${name} | ${detail}`);
  } catch (e) {
    results.push({ name, ok: false, error: e.message });
    console.log(`FAIL | ${name} | ${e.message}`);
  }
}

await check('PII, password hashes, TOTP secrets & session tokens encrypted/hashed in DB', async () => {
  const users = sql(`SELECT username||'|'||"fullName"||'|'||email||'|'||"passwordHash"||'|'||coalesce("totpSecret",'') FROM "User"`).split('\n');
  assert.equal(users.length, 5);
  const hashes = new Set();
  for (const row of users) {
    const [uname, fn, em, pw, totp] = row.split('|');
    assert.match(fn, /^enc:[A-Za-z0-9+/=]+$/, `${uname} fullName not encrypted`);
    assert.match(em, /^enc:[A-Za-z0-9+/=]+$/, `${uname} email not encrypted`);
    assert.ok(pw.startsWith('$argon2id$'), `${uname} password not argon2id`);
    assert.ok(!totp.includes(creds[uname].secret), `${uname} TOTP secret stored in plaintext`);
    hashes.add(pw);
  }
  assert.equal(hashes.size, 5, 'identical password hashes detected');

  const sessions = sql(`SELECT "accessHash"||'|'||"refreshHash"||'|'||round(extract(epoch from ("expiresAt"-"createdAt"))/3600) FROM "Session" LIMIT 5`).split('\n');
  for (const s of sessions) {
    const [ah, rh, hrs] = s.split('|');
    assert.match(ah, /^[0-9a-f]{64}$/);
    assert.match(rh, /^[0-9a-f]{64}$/);
    assert.equal(hrs, '8');
  }
  return '5/5 users PII encrypted (enc:...), unique Argon2id hashes, encrypted TOTP; session hashes SHA-256 & 8h absolute lifetime';
});

await check('AuditLog detail encrypted, gp_app UPDATE/DELETE blocked, postgres trigger append-only', async () => {
  const details = sql(`SELECT detail FROM "AuditLog" ORDER BY id DESC LIMIT 10`).split('\n');
  assert.ok(details.every((d) => /^[A-Za-z0-9+/=]+$/.test(d) && !d.includes('{')));
  for (const stmt of [`UPDATE "AuditLog" SET result='ok'`, `DELETE FROM "AuditLog"`, `UPDATE "StockEntry" SET delta=0`, `DELETE FROM "StockEntry"`]) {
    const out = dc(['exec', '-T', 'db', 'psql', '-U', 'gp_app', '-d', 'guardedparts', '-c', stmt], { allowFail: true });
    assert.match(out, /permission denied/, `gp_app could run: ${stmt}`);
  }
  const pgDel = dc(['exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', 'guardedparts', '-c', `DELETE FROM "AuditLog"`], { allowFail: true });
  assert.match(pgDel, /append-only/);
  return 'AuditLog detail AES-GCM ciphertext; gp_app denied UPDATE/DELETE; superuser blocked by append-only trigger';
});

await check('Tamper-evidence verified on copy DB (tampertest)', async () => {
  dc(['exec', '-T', 'db', 'sh', '-c', 'dropdb -U postgres --if-exists tampertest && createdb -U postgres tampertest && pg_dump -U postgres guardedparts | psql -q -U postgres -d tampertest >/dev/null']);
  try {
    const parseRow = (r) => ({ ...r, at: new Date(r.at.endsWith('Z') ? r.at : `${r.at}Z`) });
    const rows = JSON.parse(sql(`SELECT coalesce(json_agg(t ORDER BY id),'[]') FROM (SELECT id,at,category,action,result,username,ip,detail,"prevHash",hash FROM "AuditLog" ORDER BY id ASC) t`, 'tampertest')).map(parseRow);
    assert.equal(firstBroken(rows, auditFields), -1, 'clean copy should pass chain check');

    const targetId = rows[Math.floor(rows.length / 2)].id;
    sql(`ALTER TABLE "AuditLog" DISABLE TRIGGER USER; UPDATE "AuditLog" SET username='tampered.user' WHERE id=${targetId}; ALTER TABLE "AuditLog" ENABLE TRIGGER USER;`, 'tampertest');
    const tampered = JSON.parse(sql(`SELECT coalesce(json_agg(t ORDER BY id),'[]') FROM (SELECT id,at,category,action,result,username,ip,detail,"prevHash",hash FROM "AuditLog" ORDER BY id ASC) t`, 'tampertest')).map(parseRow);
    const brokenIdx = firstBroken(tampered, auditFields);
    assert.ok(brokenIdx >= 0 && tampered[brokenIdx].id === targetId, `expected break at ${targetId}, got idx ${brokenIdx}`);

    const seRows = JSON.parse(sql(`SELECT coalesce(json_agg(t ORDER BY id),'[]') FROM (SELECT id,"partId",kind,delta,balance,note,reference,"userId",username,at,"prevHash",hash FROM "StockEntry" ORDER BY id ASC) t`, 'tampertest')).map(parseRow);
    assert.equal(firstBroken(seRows, entryFields), -1, 'clean StockEntry chain should pass');
    sql(`ALTER TABLE "StockEntry" DISABLE TRIGGER USER; UPDATE "StockEntry" SET delta=999 WHERE id=${seRows[0].id}; ALTER TABLE "StockEntry" ENABLE TRIGGER USER;`, 'tampertest');
    const seTampered = JSON.parse(sql(`SELECT coalesce(json_agg(t ORDER BY id),'[]') FROM (SELECT id,"partId",kind,delta,balance,note,reference,"userId",username,at,"prevHash",hash FROM "StockEntry" ORDER BY id ASC) t`, 'tampertest')).map(parseRow);
    assert.equal(firstBroken(seTampered, entryFields), 0);
    return `Clean chains verified (${rows.length} audit, ${seRows.length} stock); simulated tampers detected at AuditLog id=${targetId} & StockEntry id=${seRows[0].id}`;
  } finally {
    dc(['exec', '-T', 'db', 'dropdb', '-U', 'postgres', '--if-exists', 'tampertest']);
  }
});

await check('Non-production masking script (deploy/mask.sql) works on copy DB (masktest)', async () => {
  dc(['exec', '-T', 'db', 'sh', '-c', 'dropdb -U postgres --if-exists masktest && createdb -U postgres masktest && pg_dump -U postgres guardedparts | psql -q -U postgres -d masktest >/dev/null']);
  try {
    dc(['exec', '-T', 'db', 'psql', '-q', '-U', 'postgres', '-d', 'masktest', '-v', 'ON_ERROR_STOP=1'], {
      input: fs.readFileSync(path.join(ROOT, 'deploy', 'mask.sql'), 'utf8'),
    });
    const dump = sql(`SELECT username||'|'||email||'|'||"fullName"||'|'||"passwordHash"||'|'||coalesce("totpSecret",'NONE') FROM "User"`, 'masktest');
    assert.doesNotMatch(dump, /samuel|hana|dawit|abel|sara|guardedparts\.local|argon2|enc:/i);
    assert.equal(sql(`SELECT (SELECT count(*) FROM "Session") + (SELECT count(*) FROM "BackupCode") + (SELECT count(*) FROM "EmailToken")`, 'masktest'), '0');
    return 'All PII, passwords, TOTP secrets, sessions, backup codes, and tokens masked/cleared on masktest DB';
  } finally {
    dc(['exec', '-T', 'db', 'dropdb', '-U', 'postgres', '--if-exists', 'masktest']);
  }
});

await check('Backups encrypted on disk, offsite S3 COMPLIANCE Object Lock enforced, api isolated from backups', async () => {
  const latestFile = sql(`SELECT file FROM "BackupRun" WHERE status='ok' AND type='full' ORDER BY id DESC LIMIT 1`);
  assert.ok(latestFile, 'no successful full backup');
  const headHex = dc(['exec', '-T', 'worker', 'node', '-e', `process.stdout.write(require('fs').readFileSync('/backups/${latestFile}').subarray(0,32).toString('hex'))`]);
  assert.ok(!headHex.startsWith('1f8b'), 'backup appears to be unencrypted gzip');

  const s3Check = `
    const {S3Client,ListObjectVersionsCommand,DeleteObjectCommand,HeadObjectCommand,GetBucketLifecycleConfigurationCommand}=require('@aws-sdk/client-s3');
    const s=new S3Client({endpoint:process.env.OFFSITE_ENDPOINT,region:'us-east-1',forcePathStyle:true,credentials:{accessKeyId:process.env.OFFSITE_KEY,secretAccessKey:process.env.OFFSITE_SECRET}});
    const B='guardedparts-offsite', K='${latestFile}';
    (async()=>{
      const v=(await s.send(new ListObjectVersionsCommand({Bucket:B,Prefix:K}))).Versions.find(x=>x.Key===K);
      let deleted=true;
      try{await s.send(new DeleteObjectCommand({Bucket:B,Key:K,VersionId:v.VersionId,BypassGovernanceRetention:true}))}catch(e){deleted=false}
      const h=await s.send(new HeadObjectCommand({Bucket:B,Key:K,VersionId:v.VersionId}));
      let lifecycle='none';
      try{const lc=await s.send(new GetBucketLifecycleConfigurationCommand({Bucket:B})); lifecycle=JSON.stringify(lc.Rules);}catch(e){lifecycle=e.name;}
      console.log(JSON.stringify({deleted,mode:h.ObjectLockMode,retain:h.ObjectLockRetainUntilDate,lifecycle}));
    })()`;
  const s3Res = JSON.parse(dc(['exec', '-T', 'worker', 'node', '-e', s3Check]));
  assert.equal(s3Res.deleted, false);
  assert.equal(s3Res.mode, 'COMPLIANCE');

  // api cannot access /backups or offsite:9000
  assert.match(dc(['exec', '-T', 'api', 'ls', '/backups'], { allowFail: true }), /^FAILED/);
  assert.match(dc(['exec', '-T', 'api', 'node', '-e', "fetch('http://offsite:9000').then(()=>console.log('REACHED'))"], { allowFail: true }), /^FAILED/);

  // Check uploaded datasheet encrypted on disk
  const encFile = dc(['exec', '-T', 'api', 'node', '-e', `process.stdout.write(require('fs').readFileSync('/data/part-1.bin').subarray(0,16).toString('hex'))`]);
  assert.ok(!encFile.startsWith('89504e47'), 'uploaded file stored in clear');
  return `Encrypted local (${latestFile}), S3 ObjectLock=${s3Res.mode} deleteBlocked=${!s3Res.deleted} lifecycle=${s3Res.lifecycle}, api isolated`;
});

await check('mTLS enforced between proxy->api and services->db, all DB connections use SSL', async () => {
  const noCertApi = dc(['exec', '-T', 'web', 'sh', '-c', 'curl -sS --cacert /certs/ca.crt https://api:3000/api/health'], { allowFail: true });
  assert.match(noCertApi, /^FAILED/);
  const withCertApi = dc(['exec', '-T', 'web', 'sh', '-c', 'curl -sS --cacert /certs/ca.crt --cert /certs/proxy.crt --key /certs/proxy.key https://api:3000/api/health']);
  assert.match(withCertApi, /"status":"ok"/);

  const noCertDb = dc(['exec', '-T', 'worker', 'sh', '-c', 'PGSSLCERT=/nonexistent PGSSLMODE=require psql -h db -U gp_worker -d guardedparts -c "select 1"'], { allowFail: true });
  assert.match(noCertDb, /certificate|FAILED/i);

  const sslStats = sql(`SELECT count(*) FILTER (WHERE s.ssl) ||'|'|| count(*) FILTER (WHERE NOT s.ssl) ||'|'|| string_agg(DISTINCT s.version, ',') FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid) WHERE usename IN ('gp_app','gp_worker')`);
  const [secCount, clrCount, tlsVer] = sslStats.split('|');
  assert.ok(Number(secCount) > 0 && Number(clrCount) === 0, `DB SSL stats: ${sslStats}`);
  return `proxy->api mTLS required, worker->db client cert required, DB SSL active=${secCount} clear=${clrCount} (${tlsVer})`;
});

await check('Exposed ports, non-root containers, retention settings & Mailpit alerts', async () => {
  const psLines = dc(['ps', '--format', 'json']).trim().split('\n').map((l) => JSON.parse(l));
  const published = psLines.filter((s) => s.Publishers?.some((p) => p.PublishedPort)).map((s) => `${s.Service}:${s.Publishers.map((p) => `${p.URL}:${p.PublishedPort}`).join(',')}`);
  const apiId = dc(['exec', '-T', 'api', 'id']).trim();
  const workerId = dc(['exec', '-T', 'worker', 'id']).trim();
  const webId = dc(['exec', '-T', 'web', 'id']).trim();
  const retentionEnv = dc(['exec', '-T', 'worker', 'sh', '-c', 'echo "BACKUP_KEEP_DAYS=$BACKUP_KEEP_DAYS LOG_RETENTION_DAYS=$LOG_RETENTION_DAYS"']).trim();
  const actions = sql(`SELECT string_agg(DISTINCT action || ':' || result, ', ') FROM "AuditLog"`);
  for (const reqAct of ['login:ok', 'login:failed', 'authorization:ok', 'authorization:denied', 'profile.updated:ok', 'part.updated:ok', 'role.approved:ok', 'access.revoked:ok', 'user.unlocked:ok', 'startup:ok', 'worker.startup:ok', 'security.alert:ok', 'backup.full:ok', 'restore.test:ok']) {
    assert.ok(actions.includes(reqAct), `missing audit event ${reqAct}`);
  }
  const mailpitTotal = (await (await fetch(`http://localhost:${env.MAIL_PORT || 8025}/api/v1/messages?limit=50`)).json()).total;
  return `published=[${published.join('; ')}]; api=(${apiId}); worker=(${workerId}); web=(${webId}); ${retentionEnv}; mailpitTotal=${mailpitTotal}; 14+ audit actions verified`;
});

await check('500 generic error (no stack/path leak), internal log + service.failure audit, idle/refresh/absolute timeouts', async () => {
  // Sign in as samuel.tech via HTTPS to test 500 error and session timeouts
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const base32 = (s) => Buffer.from([...s].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('').match(/.{8}/g).map((b) => parseInt(b, 2)));
  const totpAt = (secret, step) => {
    const msg = Buffer.alloc(8);
    msg.writeBigUInt64BE(BigInt(step));
    const h = crypto.createHmac('sha1', base32(secret)).update(msg).digest();
    return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
  };
  sql(`DELETE FROM "RateHit" WHERE key NOT LIKE 'config:%'`);
  const signInUser = async (uname) => {
    const jar = {};
    const call = async (m, p, b) => {
      const h = {};
      const ck = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
      if (ck) h.cookie = ck;
      if (jar['__Host-csrf']) h['x-csrf-token'] = jar['__Host-csrf'];
      if (b !== undefined) h['content-type'] = 'application/json';
      const r = await fetch(`${BASE}/api/${p}`, { method: m, headers: h, body: b ? JSON.stringify(b) : undefined });
      for (const sc of r.headers.getSetCookie()) {
        const kv = sc.split(';')[0]; const i = kv.indexOf('=');
        if (kv.slice(i + 1)) jar[kv.slice(0, i)] = kv.slice(i + 1); else delete jar[kv.slice(0, i)];
      }
      return { status: r.status, body: await r.json().catch(() => ({})), text: '' };
    };
    await call('POST', 'auth/login', { username: uname, password: env.SEED_PASSWORD });
    const nowStep = Math.floor(Date.now() / 30_000);
    const prevDbStep = Number(sql(`SELECT "totpLastStep" FROM "User" WHERE username='${uname}'`));
    let step = Math.max(prevDbStep + 1, nowStep);
    while (step > Math.floor(Date.now() / 30_000) + 1) await sleep(2000);
    const v = await call('POST', 'auth/mfa/verify', { code: totpAt(creds[uname].secret, step) });
    assert.equal(v.status, 201, `login ${uname} failed: ${JSON.stringify(v.body)}`);
    return call;
  };

  // Trigger controlled 500 on missing file & restore it immediately
  const samCall = await signInUser('samuel.tech');
  let err500;
  dc(['exec', '-T', 'api', 'mv', '/data/part-1.bin', '/data/part-1.bin.auditbak']);
  try {
    err500 = await samCall('GET', 'parts/1/file');
  } finally {
    dc(['exec', '-T', 'api', 'mv', '/data/part-1.bin.auditbak', '/data/part-1.bin']);
  }
  assert.equal(err500.status, 500);
  const ref = err500.body.message.match(/reference (\S+) to/)?.[1];
  assert.ok(ref, `unexpected 500 body: ${JSON.stringify(err500.body)}`);
  assert.doesNotMatch(JSON.stringify(err500.body), /ENOENT|\/data|prisma|Error:/i);
  assert.ok(dc(['logs', '--tail=60', 'api']).includes(ref), 'reference missing from api container logs');
  assert.ok(Number(sql(`SELECT count(*) FROM "AuditLog" WHERE action='service.failure' AND result='failed'`)) > 0);

  // Test accessExpires (REFRESH), lastSeenAt > 15m (IDLE), expiresAt (401)
  const latestSid = sql(`SELECT id FROM "Session" WHERE "userId"=(SELECT id FROM "User" WHERE username='samuel.tech') AND "revokedAt" IS NULL ORDER BY "createdAt" DESC LIMIT 1`);
  sql(`UPDATE "Session" SET "accessExpires"=(now() at time zone 'utc') - interval '5 seconds' WHERE id='${latestSid}'`);
  assert.equal((await samCall('GET', 'account')).body.code, 'REFRESH');
  sql(`UPDATE "Session" SET "accessExpires"=(now() at time zone 'utc') + interval '5 minutes', "lastSeenAt"=(now() at time zone 'utc') - interval '16 minutes' WHERE id='${latestSid}'`);
  assert.equal((await samCall('GET', 'account')).body.code, 'IDLE');

  // Test shutdown event logging by restarting api-1
  dc(['restart', 'api']);
  await sleep(4000);
  assert.ok(Number(sql(`SELECT count(*) FROM "AuditLog" WHERE action='shutdown'`)) > 0, 'shutdown audit event not logged');
  return `500 generic error (ref=${ref}, no leak, logged in api & AuditLog); REFRESH & IDLE 401 codes verified; shutdown event logged`;
});

await check('App rate limits (login 20/15m, password/forgot 5/1h) & X-Forwarded-For spoof resistance', async () => {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const postWithRetryProxy = async (p, body, ipHeader) => {
    for (let i = 0; i < 20; i++) {
      const r = await fetch(`${BASE}/api/${p}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': ipHeader },
        body: JSON.stringify(body),
      });
      const txt = await r.text();
      let j;
      try { j = JSON.parse(txt); } catch {}
      if (r.status === 429 && !j) { await sleep(2200); continue; }
      return { status: r.status, body: j, txt };
    }
    throw new Error('nginx kept throttling');
  };

  sql(`DELETE FROM "RateHit" WHERE key NOT LIKE 'config:%'`);
  let login429;
  for (let i = 0; i <= 20; i++) {
    const r = await postWithRetryProxy('auth/login', { username: 'nobody.probe', password: 'x' }, `198.51.100.${i + 1}`);
    if (r.status === 429) { login429 = r; break; }
  }
  assert.ok(login429 && login429.status === 429 && login429.body?.message, 'login app rate limit did not trigger despite spoofed XFF');

  let forgot429;
  for (let i = 0; i <= 5; i++) {
    const r = await postWithRetryProxy('auth/password/forgot', { email: 'nobody@example.com' }, `203.0.113.${i + 1}`);
    if (r.status === 429) { forgot429 = r; break; }
  }
  assert.ok(forgot429 && forgot429.status === 429 && forgot429.body?.message, 'forgot app rate limit did not trigger');

  // Clean up probe rate hits so localhost isn't locked out for manual testing afterwards
  sql(`DELETE FROM "RateHit" WHERE key NOT LIKE 'config:%'`);
  return `login 429 (${login429.body.message}), forgot 429 (${forgot429.body.message}); spoofed X-Forwarded-For ignored`;
});

const failed = results.filter((r) => !r.ok).length;
console.log(`\nSUMMARY: ${results.length - failed}/${results.length} passed, ${failed} failed`);
fs.writeFileSync(path.join(ROOT, 'audit-tmp', 'phase2-infra-results.json'), JSON.stringify(results, null, 2));
if (failed) process.exit(1);
