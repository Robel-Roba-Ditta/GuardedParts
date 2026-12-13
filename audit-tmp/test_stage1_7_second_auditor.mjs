import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT, clearLimits, env, signIn, sql, stepUpAndDo } from './lib.mjs';

clearLimits();

assert.ok(env.SEED_AUDITOR2_PASSWORD && env.SEED_AUDITOR2_PASSWORD.length >= 12, 'SEED_AUDITOR2_PASSWORD missing in .env');
assert.notEqual(env.SEED_AUDITOR2_PASSWORD, env.SEED_PASSWORD, 'SEED_AUDITOR2_PASSWORD must differ from SEED_PASSWORD');

const dbRow = sql(`SELECT username||'|'||role FROM "User" WHERE username='rahel.auditor'`);
assert.equal(dbRow, 'rahel.auditor|AUDITOR');

// Sign in as second auditor (enrolls TOTP on first login if not yet enrolled, or uses TOTP if already enrolled)
const rahelLogin = await signIn('rahel.auditor', env.SEED_AUDITOR2_PASSWORD);
if (rahelLogin.backupCodes) {
  assert.equal(rahelLogin.backupCodes.length, 8);
}
const acc = await rahelLogin.client.req('GET', 'account');
assert.equal(acc.status, 200);
assert.equal(acc.body.user.role, 'AUDITOR');
assert.equal((await rahelLogin.client.req('GET', 'logs/verify')).status, 200);
assert.equal((await rahelLogin.client.req('GET', 'parts')).status, 403);
assert.equal((await rahelLogin.client.req('GET', 'backups')).status, 403);

// Admin cannot disable the second auditor either
const admin = await signIn('abel.admin');
const users = (await admin.client.req('GET', 'users')).body;
const rahel = users.find((u) => u.username === 'rahel.auditor');
const sam = users.find((u) => u.username === 'samuel.tech');
assert.ok(rahel && sam);
assert.equal((await stepUpAndDo(admin.client, 'abel.admin', 'POST', `users/${rahel.id}/active`, { active: false })).status, 403);

// Second auditor independently approves a privileged promotion for samuel.tech & revokes via access review (zero deadlock)
const reqRes = await stepUpAndDo(admin.client, 'abel.admin', 'POST', 'role-requests', {
  userId: sam.id,
  toRole: 'MANAGER',
  reason: 'Temporary manager cover test for dual auditor verification',
});
assert.equal(reqRes.status, 201, `role request failed: ${reqRes.text}`);
const pending = (await rahelLogin.client.req('GET', 'role-requests')).body.find((r) => r.userId === sam.id && r.status === 'PENDING');
assert.ok(pending);
assert.equal((await stepUpAndDo(rahelLogin.client, 'rahel.auditor', 'POST', `role-requests/${pending.id}/decision`, { approve: true, note: 'Approved by secondary auditor' })).status, 201);
assert.equal((await stepUpAndDo(rahelLogin.client, 'rahel.auditor', 'POST', `access-reviews/${sam.id}`, { keep: false })).status, 201);
assert.equal(sql(`SELECT role FROM "User" WHERE username='samuel.tech'`), 'TECHNICIAN');
await rahelLogin.client.req('POST', 'auth/logout', {});
await admin.client.req('POST', 'auth/logout', {});

const doc = fs.readFileSync(path.join(ROOT, 'docs', 'access-control.md'), 'utf8');
assert.match(doc, /Break-glass procedure/i);
assert.match(doc, /rahel\.auditor/);
const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
assert.match(readme, /rahel\.auditor/);

console.log('PASS | Stage 1.7: second Security Auditor seeded with separate password, TOTP enrolled, non-deadlock oversight & break-glass docs verified');
