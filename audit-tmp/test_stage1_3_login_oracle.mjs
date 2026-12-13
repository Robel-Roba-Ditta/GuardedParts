import assert from 'node:assert/strict';
import { Client, SEED, clearLimits, signIn, sql, stepUpAndDo } from './lib.mjs';

// Stage 1.3 regression test: wrong password, unknown user, disabled user (even with right password),
// and unverified user with wrong password all return identical 401; unverified user with right password gets 403.
clearLimits();
const { client: admin } = await signIn('abel.admin');
const usersList = (await admin.req('GET', 'users')).body;
const sam = usersList.find((u) => u.username === 'samuel.tech');

const rUnknown = await new Client().req('POST', 'auth/login', { username: 'no.such.user.xyz', password: 'Wrong-Password-1!' });
const rWrongActive = await new Client().req('POST', 'auth/login', { username: 'samuel.tech', password: 'Wrong-Password-1!' });
assert.equal(rUnknown.status, 401);
assert.equal(rWrongActive.status, 401);
assert.equal(rUnknown.body.message, rWrongActive.body.message);

// Disable samuel.tech via Admin API, test both wrong & right password -> must equal rUnknown!
assert.equal((await stepUpAndDo(admin, 'abel.admin', 'POST', `users/${sam.id}/active`, { active: false })).status, 201);
try {
  const rDisabledWrong = await new Client().req('POST', 'auth/login', { username: 'samuel.tech', password: 'Wrong-Password-1!' });
  const rDisabledRight = await new Client().req('POST', 'auth/login', { username: 'samuel.tech', password: SEED });
  assert.equal(rDisabledWrong.status, 401);
  assert.equal(rDisabledRight.status, 401, `Disabled account leaked via status ${rDisabledRight.status}: ${rDisabledRight.text}`);
  assert.equal(rDisabledWrong.body.message, rUnknown.body.message);
  assert.equal(rDisabledRight.body.message, rUnknown.body.message);
} finally {
  await stepUpAndDo(admin, 'abel.admin', 'POST', `users/${sam.id}/active`, { active: true });
  sql(`UPDATE "User" SET "failedLogins"=0, "lockedUntil"=NULL WHERE id=${sam.id}`);
}

// Temporarily mark samuel.tech emailVerified=false to test unverified wrong vs right password without touching registration CAPTCHA
sql(`UPDATE "User" SET "emailVerified"=false WHERE id=${sam.id}`);
try {
  const rUnverifiedWrong = await new Client().req('POST', 'auth/login', { username: 'samuel.tech', password: 'Wrong-Password-1!' });
  const rUnverifiedRight = await new Client().req('POST', 'auth/login', { username: 'samuel.tech', password: SEED });
  assert.equal(rUnverifiedWrong.status, 401);
  assert.equal(rUnverifiedWrong.body.message, rUnknown.body.message);
  assert.equal(rUnverifiedRight.status, 403);
  assert.equal(rUnverifiedRight.body.message, 'Confirm your email first.');
} finally {
  sql(`UPDATE "User" SET "emailVerified"=true, "failedLogins"=0, "lockedUntil"=NULL WHERE id=${sam.id}`);
  clearLimits();
}
console.log('PASS | Stage 1.3: unknown, wrong password, disabled (right/wrong), unverified (wrong) identical 401; unverified (right) 403');
