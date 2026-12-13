import assert from 'node:assert/strict';
import { Client, clearLimits } from './lib.mjs';

// Stage 1.4 HTTP negative test (without solving PoW): colliding vs non-colliding unverified requests
// receive identical status/message and zero Mailpit side-channel mails.
clearLimits();
const before = await (await fetch('http://localhost:8025/api/v1/messages?limit=5')).json();
const r1 = await new Client().req('POST', 'auth/register', {
  username: 'abel.admin', email: 'probe1@evil.example', fullName: 'Probe One', password: 'Tr7!vexed-Otter-lamp',
});
const r2 = await new Client().req('POST', 'auth/register', {
  username: 'nonexistent.user.xyz', email: 'probe2@evil.example', fullName: 'Probe Two', password: 'Tr7!vexed-Otter-lamp',
});
assert.equal(r1.status, 400);
assert.equal(r2.status, 400);
assert.equal(r1.body.message, r2.body.message);
const after = await (await fetch('http://localhost:8025/api/v1/messages?limit=5')).json();
assert.equal(after.total, before.total);
console.log('PASS | Stage 1.4: HTTP register probe responses identical (400) and zero collision mail sent; Jest tests email vs username collision branches');
