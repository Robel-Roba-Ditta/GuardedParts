import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import http from 'node:http';
import { BASE, Client, clearLimits, dc, env, mailsFor, signIn, sleep, sql, stepUpAndDo } from './lib.mjs';

function waitHealthy(names) {
  for (let i = 0; i < 30; i++) {
    const ok = names.every((n) => execFileSync('docker', ['inspect', '--format', '{{.State.Health.Status}}', n], { encoding: 'utf8' }).trim() === 'healthy');
    if (ok) return;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1000);
  }
}

const secret = 'stage62-webhook-secret-' + crypto.randomBytes(6).toString('hex');
const primaryEvents = [];
const escalateEvents = [];

function verifySig(raw, sig) {
  const expected = 'sha256=' + crypto.createHmac('sha256', secret).update(raw).digest('hex');
  return sig === expected;
}

const server = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const raw = Buffer.concat(chunks).toString('utf8');
    const sig = req.headers['x-guardedparts-signature'];
    const okSig = verifySig(raw, sig);
    let body = null;
    try { body = JSON.parse(raw); } catch {}
    if (req.url === '/webhook') primaryEvents.push({ okSig, body });
    if (req.url === '/escalate') escalateEvents.push({ okSig, body });
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
});

await new Promise((r) => server.listen(0, '0.0.0.0', r));
const port = server.address().port;
const hookEnv = {
  ...process.env,
  ALERT_WEBHOOK_URL: `http://host.docker.internal:${port}/webhook`,
  ALERT_ESCALATION_WEBHOOK_URL: `http://host.docker.internal:${port}/escalate`,
  ALERT_WEBHOOK_SECRET: secret,
  ALERT_ESCALATION_EMAIL: 'oncall.lead@guardedparts.local',
  ALERT_ESCALATE_MINUTES: '0.05',
  ALERT_ESCALATE_CRITICAL_MINUTES: '0.05',
};

let restored = false;
try {
  // Spin api and worker with test webhook & short escalation timers without touching .env
  dc(['up', '-d', '--no-deps', 'api', 'worker'], { env: hookEnv });
  waitHealthy(['guardedparts-api-1', 'guardedparts-api-2', 'guardedparts-worker-1']);
  for (let i = 0; i < 30; i++) {
    try {
      const r = await fetch(`${BASE}/api/health`);
      if (r.ok) break;
    } catch {}
    await sleep(1000);
  }
  await sleep(3000);
  primaryEvents.length = 0;
  escalateEvents.length = 0;

  clearLimits();
  const { client: admin } = await signIn('abel.admin');
  const { client: sara } = await signIn('sara.auditor');
  const { client: rahel } = await signIn('rahel.auditor', env.SEED_AUDITOR2_PASSWORD);
  let { client: sam } = await signIn('samuel.tech');

  const users = (await admin.req('GET', 'users')).body;
  const dawit = users.find((u) => u.username === 'dawit.store');
  const samUser = users.find((u) => u.username === 'samuel.tech');
  if (dawit.lockedUntil && new Date(dawit.lockedUntil) > new Date()) {
    await stepUpAndDo(admin, 'abel.admin', 'POST', `users/${dawit.id}/unlock`, {});
  }

  // Pick a role-grant pair not recently deduplicated within 1h
  const recentAlerts = new Set((await sara.req('GET', 'alerts')).body
    .filter((a) => Date.now() - Date.parse(a.at) < 3_600_000)
    .map((a) => `${a.type}:${a.message}`));

  // 1. Trigger failed-logins (lock dawit.store or hana.manager depending on 1h dedup)
  const lockTarget = !recentAlerts.has('failed-logins:Account dawit.store locked after 5 failed attempts.') ? 'dawit.store' : 'hana.manager';
  const lockTargetObj = users.find((u) => u.username === lockTarget);
  if (lockTargetObj.lockedUntil && new Date(lockTargetObj.lockedUntil) > new Date()) {
    await stepUpAndDo(admin, 'abel.admin', 'POST', `users/${lockTargetObj.id}/unlock`, {});
  }
  for (let i = 0; i < 5; i++) {
    await new Client().req('POST', 'auth/login', { username: lockTarget, password: 'Wrong-Password-999!' });
  }
  await stepUpAndDo(admin, 'abel.admin', 'POST', `users/${lockTargetObj.id}/unlock`, {});

  // 2. Trigger privilege-escalation (samuel.tech -> ADMIN, approved by whichever auditor avoids 1h dedup)
  const approverName = !recentAlerts.has('privilege-escalation:samuel.tech was granted ADMIN by sara.auditor.') ? 'sara.auditor' : 'rahel.auditor';
  const approver = approverName === 'sara.auditor' ? sara : rahel;
  assert.equal((await stepUpAndDo(sam, 'samuel.tech', 'POST', 'role-requests', { toRole: 'ADMIN', reason: 'Stage 6.2 alert routing verification' })).status, 201);
  const reqRow = (await approver.req('GET', 'role-requests')).body[0];
  assert.equal((await stepUpAndDo(approver, approverName, 'POST', `role-requests/${reqRow.id}/decision`, { approve: true })).status, 201);
  // Restore samuel.tech -> TECHNICIAN immediately
  assert.equal((await stepUpAndDo(approver, approverName, 'POST', `access-reviews/${samUser.id}`, { keep: false })).status, 201);

  // 3. Trigger critical token-reuse alert by replaying an old refresh token on a non-deduped user
  const replayTarget = ['dawit.store', 'hana.manager', 'abel.admin', 'samuel.tech']
    .find((u) => !recentAlerts.has(`token-reuse:An old refresh token was reused for ${u}.`)) ?? 'dawit.store';
  const { client: c1 } = await signIn(replayTarget);
  const oldJar = { ...c1.jar };
  assert.equal((await c1.req('POST', 'auth/refresh', {})).status, 201);
  const stolen = new Client();
  stolen.jar = oldJar;
  assert.equal((await stolen.req('POST', 'auth/refresh', {})).status, 401);

  // Wait for primary webhooks
  for (let i = 0; i < 15; i++) {
    if (
      primaryEvents.some((e) => e.body?.type === 'failed-logins' && e.body?.message?.includes(lockTarget))
      && primaryEvents.some((e) => e.body?.type === 'privilege-escalation' && e.body?.message?.includes('samuel.tech'))
      && primaryEvents.some((e) => e.body?.type === 'token-reuse' && e.body?.message?.includes(replayTarget))
    ) break;
    await sleep(500);
  }

  for (const t of ['failed-logins', 'privilege-escalation', 'token-reuse']) {
    const ev = primaryEvents.find((e) => e.body?.type === t && e.body?.event === 'alert.created');
    assert.ok(ev, `Missing webhook event alert.created for ${t}: ${JSON.stringify(primaryEvents)}`);
    assert.equal(ev.okSig, true, `Invalid HMAC signature on ${t} webhook`);
    assert.ok(ev.body.text && ev.body.content, 'Slack/Discord compatible text/content fields missing');
  }

  // 4. Wait for worker escalation timeout (~3-10s) and verify escalated webhook, Mailpit escalation emails, and AuditLog entry
  const escDeadline = Date.now() + 25_000;
  let escalatedOk = false;
  while (Date.now() < escDeadline) {
    if (escalateEvents.some((e) => e.body?.event === 'alert.escalated' && e.body?.type === 'token-reuse')) {
      escalatedOk = true;
      break;
    }
    await sleep(1000);
  }
  assert.ok(escalatedOk, `Escalation webhook did not fire within 25s: ${JSON.stringify(escalateEvents)}`);
  assert.ok(escalateEvents.every((e) => e.okSig), 'Escalation webhook had invalid HMAC signature');

  await sleep(1000);
  const escMailsAdmin = await mailsFor('abel.admin@guardedparts.local');
  const escMailsOnCall = await mailsFor('oncall.lead@guardedparts.local');
  assert.ok(escMailsAdmin.some((m) => /ESCALATION: unacknowledged/.test(m.subject)), 'Missing escalation mail to Admin');
  assert.ok(escMailsOnCall.some((m) => /ESCALATION: unacknowledged critical/.test(m.subject)), 'Missing escalation mail to oncall contact');
  assert.ok(Number(sql(`SELECT count(*) FROM "AuditLog" WHERE action='security.alert.escalated' AND result='ok'`)) >= 1);

  // Cleanly acknowledge alerts opened in the last 2 minutes
  const openAlerts = (await sara.req('GET', 'alerts')).body.filter((a) => !a.acknowledgedAt);
  for (const a of openAlerts) await sara.req('POST', `alerts/${a.id}/acknowledge`, {});

  console.log(`PASS | Stage 6.2: Alert webhooks (failed-logins, privilege-escalation, critical token-reuse), HMAC signatures, escalation webhook & on-call escalation mail verified`);
} finally {
  server.close();
  if (!restored) {
    dc(['up', '-d', '--no-deps', 'api', 'worker']);
    waitHealthy(['guardedparts-api-1', 'guardedparts-api-2', 'guardedparts-worker-1']);
    for (let i = 0; i < 30; i++) {
      try {
        const r = await fetch(`${BASE}/api/health`);
        if (r.ok) break;
      } catch {}
      await sleep(1000);
    }
    restored = true;
  }
}
