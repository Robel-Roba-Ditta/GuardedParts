import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { SEED, clearLimits, signIn, stepUpAndDo } from './lib.mjs';

clearLimits();

// 1. Live HTTPS API rejects breached password Summer2024!@# on PUT /api/account/password
const { client } = await signIn('samuel.tech');
const liveRes = await stepUpAndDo(client, 'samuel.tech', 'PUT', 'account/password', {
  current: SEED,
  next: 'Summer2024!@#',
});
assert.equal(liveRes.status, 400, `Expected 400 for breached Summer2024!@#, got ${liveRes.status}: ${liveRes.text}`);
assert.match(liveRes.body.message, /breach/i);
await client.req('POST', 'auth/logout', {});

// 2. Real built container image isolated on internal-only network (HIBP genuinely unreachable)
const containerTest = `
  (async () => {
    const { Logger } = require('@nestjs/common');
    const warns = [];
    const origWarn = Logger.prototype.warn;
    Logger.prototype.warn = function(m) { warns.push(String(m)); };
    try {
      const { assertGoodPassword } = require('./dist/auth');
      process.env.HIBP = 'on';
      process.env.HIBP_FAIL_MODE = 'fallback';
      let hitFallback = false;
      try { await assertGoodPassword('P@ssw0rd1234!', ['user']); } catch (e) { if (e.status === 400) hitFallback = true; }
      if (!hitFallback) throw new Error('Expected 400 for local breached password offline');

      let hitSummer = false;
      try { await assertGoodPassword('Summer2024!@#', ['user']); } catch (e) { if (e.status === 400 && /breach/i.test(e.message)) hitSummer = true; }
      if (!hitSummer) throw new Error('Expected 400 breached error for Summer2024!@# offline');

      await assertGoodPassword('Kx9!mZp#4kLr7vW2', ['user']);
      if (!warns.some((w) => w.includes('fail_mode=fallback'))) throw new Error('Expected fallback warning: ' + warns.join('; '));

      process.env.HIBP_FAIL_MODE = 'closed';
      let hitClosed = false;
      try { await assertGoodPassword('Kx9!mZp#4kLr7vW2', ['user']); } catch (e) { if (e.status === 503) hitClosed = true; }
      if (!hitClosed) throw new Error('Expected 503 for HIBP_FAIL_MODE=closed offline');
      console.log('INTERNAL_NET_OFFLINE_OK');
    } finally {
      Logger.prototype.warn = origWarn;
    }
  })().catch((e) => { console.error(e); process.exit(1); });
`;
const out = execFileSync('docker', [
  'run', '--rm', '--network', 'guardedparts_data', 'guardedparts-api:latest',
  'node', '-e', containerTest,
], { encoding: 'utf8' });
assert.match(out, /INTERNAL_NET_OFFLINE_OK/);

console.log('PASS | Stage 4.1: bundled top-100k dataset rejects breached passwords offline and HIBP_FAIL_MODE=fallback|closed verified on internal-only network');
