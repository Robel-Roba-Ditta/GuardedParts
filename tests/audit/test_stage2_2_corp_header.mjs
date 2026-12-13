import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { BASE } from './lib.mjs';

for (const p of ['/', '/api/health', '/favicon.svg']) {
  const res = await fetch(`${BASE}${p}`);
  assert.equal(res.status, 200, `${p} status ${res.status}`);
  assert.equal(res.headers.get('cross-origin-resource-policy'), 'same-origin', `${p} CORP mismatch`);
  assert.equal(res.headers.get('cross-origin-opener-policy'), 'same-origin', `${p} COOP mismatch`);
}

const curlOut = execFileSync('curl.exe', ['-k', '-sSI', `${BASE}/`], { encoding: 'utf8' });
assert.match(curlOut, /^Cross-Origin-Resource-Policy:\s*same-origin/im);
assert.match(curlOut, /^Cross-Origin-Opener-Policy:\s*same-origin/im);

console.log('PASS | Stage 2.2: Cross-Origin-Resource-Policy: same-origin & Cross-Origin-Opener-Policy: same-origin verified on HTML, assets, and API');
