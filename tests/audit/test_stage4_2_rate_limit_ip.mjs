import assert from 'node:assert/strict';
import { BASE, clearLimits, dc, signIn, sleep, sql } from './lib.mjs';

clearLimits();

// 1. Nginx ignores spoofed X-Forwarded-For from outside TRUSTED_PROXY_CIDR and logs normalized client IP
const spoofUser = 'spoof.probe';
const spoofRes = await fetch(`${BASE}/api/auth/login`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.77' },
  body: JSON.stringify({ username: spoofUser, password: 'Wrong-Password-123!' }),
});
assert.equal(spoofRes.status, 401);
const loggedIp = sql(`SELECT ip FROM "AuditLog" WHERE username='${spoofUser}' ORDER BY id DESC LIMIT 1`);
assert.notEqual(loggedIp, '198.51.100.77', 'AuditLog accepted spoofed X-Forwarded-For!');
assert.match(loggedIp, /^\d{1,3}(\.\d{1,3}){3}$/, `Expected normalized IPv4 address, got ${loggedIp}`);

// 2. Express trust-proxy predicate inside api rejects X-Forwarded-For from loopback / untrusted sources
const directProxyTest = `
  const http = require('node:http');
  const express = require('express');
  const { isIpInCidrs, clientIp } = require('./dist/http');
  const cidrs = (process.env.TRUSTED_API_PROXIES || '172.16.0.0/12').split(',').map((s) => s.trim()).filter(Boolean);
  const app = express();
  app.set('trust proxy', (ip) => isIpInCidrs(ip, cidrs));
  app.get('/ip', (req, res) => res.json({ ip: clientIp(req) }));
  const srv = app.listen(0, '127.0.0.1', async () => {
    try {
      const port = srv.address().port;
      const r = await fetch('http://127.0.0.1:' + port + '/ip', { headers: { 'x-forwarded-for': '203.0.113.88' } });
      const j = await r.json();
      if (j.ip !== '127.0.0.1') throw new Error('Expected loopback 127.0.0.1, got ' + j.ip);
      console.log('DIRECT_API_SPOOF_IGNORED');
    } finally { srv.close(); }
  });
`;
const directOut = dc(['exec', '-T', 'api', 'node', '-e', directProxyTest]);
assert.match(directOut, /DIRECT_API_SPOOF_IGNORED/);

// 3. Per-account login limit triggers 429 on victim.probe while hana.manager on same NAT IP still signs in
clearLimits();
let victim429 = false;
for (let i = 0; i < 12; i++) {
  const r = await fetch(`${BASE}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: 'victim.probe', password: 'Wrong-Password-123!' }),
  });
  const j = await r.json().catch(() => null);
  if (r.status === 429 && j?.message) { victim429 = true; break; }
  if (r.status === 429 && !j) { await sleep(2200); i--; continue; }
}
assert.equal(victim429, true, 'Expected per-account login-user limit 429 for victim.probe');

const hana = await signIn('hana.manager');
await hana.client.req('POST', 'auth/logout', {});

// 4. Per-account forgot-password limit (5/h) isolates one target email from other accounts on same NAT IP
clearLimits();
let forgot429 = false;
for (let i = 0; i < 6; i++) {
  const r = await fetch(`${BASE}/api/auth/password/forgot`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'victim.reset@example.com' }),
  });
  if (r.status === 429) { forgot429 = true; break; }
}
assert.equal(forgot429, true, 'Expected per-account forgot-user 429');
const otherForgot = await fetch(`${BASE}/api/auth/password/forgot`, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ email: 'other.user@example.com' }),
});
assert.equal(otherForgot.status, 201, 'Other user on same NAT IP must not be locked out by victim forgot flood');
clearLimits();

console.log(`PASS | Stage 4.2: spoofed X-Forwarded-For rejected at Nginx & API, normalized IP=${loggedIp} logged, per-account rate limits isolate shared NAT clients`);
