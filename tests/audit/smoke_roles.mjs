import assert from 'node:assert/strict';
import { clearLimits, env, signIn } from './lib.mjs';

clearLimits();
const roles = [
  ['samuel.tech', 'TECHNICIAN', env.SEED_PASSWORD],
  ['dawit.store', 'STOREKEEPER', env.SEED_PASSWORD],
  ['hana.manager', 'MANAGER', env.SEED_PASSWORD],
  ['abel.admin', 'ADMIN', env.SEED_PASSWORD],
  ['sara.auditor', 'AUDITOR', env.SEED_PASSWORD],
  ['rahel.auditor', 'AUDITOR', env.SEED_AUDITOR2_PASSWORD || env.SEED_PASSWORD],
];

for (const [username, expectedRole, password] of roles) {
  const { client } = await signIn(username, password);
  const acc = await client.req('GET', 'account');
  assert.equal(acc.status, 200, `${username} account check failed: ${acc.status}`);
  assert.equal(acc.body.user.role, expectedRole);
  await client.req('POST', 'auth/logout', {});
  console.log(`PASS | role login ${username} -> ${expectedRole}`);
}
