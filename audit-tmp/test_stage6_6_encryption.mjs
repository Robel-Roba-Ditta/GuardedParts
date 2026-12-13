import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { Client, ROOT, SEED, clearLimits, nextCode, sql } from './lib.mjs';

clearLimits();

// 1. All existing & new Session rows in Postgres must store enc:... ciphertext for csrf, userAgent, and challenge
const unsealedSessions = Number(sql(
  `SELECT count(*) FROM "Session" WHERE csrf NOT LIKE 'enc:%' OR "userAgent" NOT LIKE 'enc:%' OR (challenge IS NOT NULL AND challenge NOT LIKE 'enc:%')`,
));
assert.equal(unsealedSessions, 0, `Found ${unsealedSessions} unencrypted Session rows in Postgres`);

// 2. Sign in with custom User-Agent, verify DB stores enc:..., API returns decrypted userAgent, CSRF works before & after refresh
const ua = `GuardedParts-Stage66-${Date.now().toString(36)}`;
const c = new Client();
const r1 = await c.req('POST', 'auth/login', { username: 'samuel.tech', password: SEED }, { headers: { 'user-agent': ua } });
assert.equal(r1.status, 201);
const { code } = await nextCode('samuel.tech');
const r2 = await c.req('POST', 'auth/mfa/verify', { code }, { headers: { 'user-agent': ua } });
assert.equal(r2.status, 201);

const me = await c.req('GET', 'account');
assert.equal(me.status, 200);
assert.ok(me.body.sessions.some((s) => s.userAgent === ua), 'Decrypted User-Agent not returned by GET /api/account');

const rowRaw = sql(`SELECT csrf||'|'||"userAgent" FROM "Session" WHERE id='${me.body.currentSession}'`);
const [dbCsrf, dbUa] = rowRaw.split('|');
assert.match(dbCsrf, /^enc:[A-Za-z0-9+/=]+$/);
assert.match(dbUa, /^enc:[A-Za-z0-9+/=]+$/);
assert.ok(!dbUa.includes('GuardedParts-Stage66'), 'Plaintext User-Agent leaked in DB');

// Verify CSRF check + refresh re-issue both succeed using decrypted DB secret
assert.equal((await c.req('PUT', 'account/profile', { fullName: 'Samuel Tadesse' })).status, 200);
assert.equal((await c.req('POST', 'auth/refresh', {})).status, 201);
assert.equal((await c.req('PUT', 'account/profile', { fullName: 'Samuel Tadesse' })).status, 200);
await c.req('POST', 'auth/logout', {});

const dcDoc = fs.readFileSync(path.join(ROOT, 'docs', 'data-classification.md'), 'utf8');
assert.match(dcDoc, /manage-bde -status/i);
assert.match(dcDoc, /BitLocker/i);
assert.match(dcDoc, /Session\.csrf/i);

console.log('PASS | Stage 6.6: Session CSRF/challenge/userAgent AES-256-GCM encryption at rest, live migration/read/write/refresh, and data-classification checks verified');
