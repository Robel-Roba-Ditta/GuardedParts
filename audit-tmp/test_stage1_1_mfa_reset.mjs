import assert from 'node:assert/strict';
import { Client, SEED, clearLimits, mailsFor, nextCode, sleep, sql, totpAt } from './lib.mjs';

// Stage 1.1 regression test: reset MFA right after using a future-skew TOTP step (+1),
// then immediately re-enroll and sign in within the same 30s window.
clearLimits();
const c = new Client();
const r0 = await c.req('POST', 'auth/login', { username: 'samuel.tech', password: SEED });
assert.equal(r0.status, 201);
if (r0.body.next === 'enroll') {
  const s = await c.req('POST', 'auth/mfa/setup', {});
  await c.req('POST', 'auth/mfa/verify', { code: totpAt(s.body.secret, Math.floor(Date.now() / 30_000)) });
} else {
  const { code } = await nextCode('samuel.tech');
  assert.equal((await c.req('POST', 'auth/mfa/verify', { code })).status, 201);
}

// Force totpLastStep ahead by +1 step to simulate clock-window reuse scenario
const nowStep = Math.floor(Date.now() / 30_000);
sql(`UPDATE "User" SET "totpLastStep"=${nowStep + 1} WHERE username='samuel.tech'`);

const anon = new Client();
assert.equal((await anon.req('POST', 'auth/mfa/recover', { username: 'samuel.tech', password: SEED })).status, 201);
await sleep(800);
const mail = (await mailsFor('samuel.tech@guardedparts.local')).find((m) => /two-step sign-in/.test(m.subject));
assert.ok(mail, 'MFA recovery email missing');
const tok = mail.text.match(/\/mfa-reset#([A-Za-z0-9_-]+)/)?.[1];
assert.ok(tok);

assert.equal((await anon.req('POST', 'auth/mfa/reset', { token: tok })).status, 201);
assert.equal(sql(`SELECT "totpLastStep" FROM "User" WHERE username='samuel.tech'`), '0', 'totpLastStep must reset to 0');

// Immediate re-enrollment at current nowStep (without waiting 30s!) must succeed
const c2 = new Client();
const l2 = await c2.req('POST', 'auth/login', { username: 'samuel.tech', password: SEED });
assert.equal(l2.status, 201);
assert.equal(l2.body.next, 'enroll');
const s2 = await c2.req('POST', 'auth/mfa/setup', {});
assert.equal(s2.status, 201);
const immediateNow = Math.floor(Date.now() / 30_000);
const v2 = await c2.req('POST', 'auth/mfa/verify', { code: totpAt(s2.body.secret, immediateNow) });
assert.equal(v2.status, 201, `Immediate re-enrollment failed: ${v2.status} ${v2.text}`);
assert.equal((await c2.req('GET', 'account')).status, 200);
console.log('PASS | Stage 1.1: mfa/reset resets totpLastStep=0 and immediate re-enrollment + login succeeded (200)');
