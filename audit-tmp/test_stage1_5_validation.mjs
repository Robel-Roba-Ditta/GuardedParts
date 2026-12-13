import assert from 'node:assert/strict';
import { Client, SEED, clearLimits, signIn, stepUpAndDo } from './lib.mjs';

// Stage 1.5 regression test: WebAuthn bodies & stock.csv kind query validated with Zod strict schemas.
clearLimits();
const { client: sam } = await signIn('samuel.tech');
for (const bad of [{}, { unexpected: true }, { id: '../bad', rawId: 'abc', type: 'public-key', response: {} }]) {
  const r = await stepUpAndDo(sam, 'samuel.tech', 'POST', 'auth/passkey/register', bad);
  assert.equal(r.status, 400, `passkey/register accepted ${JSON.stringify(bad)} -> ${r.status}`);
  assert.doesNotMatch(r.text, /stack|prisma|Error:/i);
}

const preMfa = new Client();
assert.equal((await preMfa.req('POST', 'auth/login', { username: 'samuel.tech', password: SEED })).status, 201);
for (const bad of [{}, { id: 'bad$id', rawId: 'abc', type: 'public-key', response: {} }]) {
  const r = await preMfa.req('POST', 'auth/passkey/verify', bad);
  assert.equal(r.status, 400, `passkey/verify accepted ${JSON.stringify(bad)} -> ${r.status}`);
  assert.doesNotMatch(r.text, /stack|prisma|Error:/i);
}

const { client: mgr } = await signIn('hana.manager');
assert.equal((await mgr.req('GET', 'reports/stock.csv')).status, 200);
assert.equal((await mgr.req('GET', 'reports/stock.csv?kind=stock')).status, 200);
assert.equal((await mgr.req('GET', 'reports/stock.csv?kind=movements')).status, 200);
assert.equal((await mgr.req('GET', 'reports/stock.csv?kind=bogus')).status, 400);
assert.equal((await mgr.req('GET', 'reports/stock.csv?kind=stock&extra=1')).status, 400);
clearLimits();
console.log('PASS | Stage 1.5: WebAuthn register/verify malformed payloads and invalid stock.csv kind rejected with 400');
