import assert from 'node:assert/strict';
import { clearLimits, signIn } from './lib.mjs';

clearLimits();
const roles = [
  ['samuel.tech', 'TECHNICIAN'],
  ['dawit.store', 'STOREKEEPER'],
  ['hana.manager', 'MANAGER'],
  ['abel.admin', 'ADMIN'],
  ['sara.auditor', 'AUDITOR'],
];

for (const [username, expectedRole] of roles) {
  const { client } = await signIn(username);
  const acc = await client.req('GET', 'account');
  assert.equal(acc.status, 200, `${username} account check failed: ${acc.status}`);
  assert.equal(acc.body.user.role, expectedRole);
  await client.req('POST', 'auth/logout', {});
  console.log(`PASS | role login ${username} -> ${expectedRole}`);
}
