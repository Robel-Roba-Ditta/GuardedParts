import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { SEED, clearLimits, signIn, stepUpAndDo } from './lib.mjs';

// Stage 1.2 regression test: 6 rejected weak passwords must NOT rate-limit user,
// while 6 wrong current-password attempts MUST return 429.
clearLimits();
const { client } = await signIn('samuel.tech');

for (const bad of ['Ab1!', 'alllowercase1234', 'MyPassword-2026!', 'Samuel-2026-xyz!', 'short2!', 'NoDigitsHere!!']) {
  const r = await stepUpAndDo(client, 'samuel.tech', 'PUT', 'account/password', { current: SEED, next: bad });
  assert.equal(r.status, 400, `Expected 400 for weak password ${bad}, got ${r.status}`);
}

const tmpPw = `Tmp-${crypto.randomBytes(8).toString('base64url')}-9!`;
assert.equal((await stepUpAndDo(client, 'samuel.tech', 'PUT', 'account/password', { current: SEED, next: tmpPw })).status, 200);
assert.equal((await stepUpAndDo(client, 'samuel.tech', 'PUT', 'account/password', { current: tmpPw, next: SEED })).status, 200);

clearLimits();
for (let i = 0; i < 5; i++) {
  const r = await stepUpAndDo(client, 'samuel.tech', 'PUT', 'account/password', { current: 'WrongCurrent-1!', next: tmpPw });
  assert.equal(r.status, 400, `Attempt ${i + 1} expected 400, got ${r.status}`);
}
const sixth = await stepUpAndDo(client, 'samuel.tech', 'PUT', 'account/password', { current: 'WrongCurrent-1!', next: tmpPw });
assert.equal(sixth.status, 429, `6th wrong current password expected 429, got ${sixth.status}`);
clearLimits();
console.log('PASS | Stage 1.2: 6 weak passwords stayed 400 + change succeeded; 6th wrong current password hit 429');
