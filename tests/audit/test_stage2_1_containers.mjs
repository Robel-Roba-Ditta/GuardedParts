import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { BASE, dc } from './lib.mjs';

for (const svc of ['lb', 'web', 'api', 'worker', 'offsite', 'mail']) {
  const idOut = dc(['exec', '-T', svc, 'id']).trim();
  assert.ok(!idOut.startsWith('uid=0('), `${svc} unexpectedly runs as root: ${idOut}`);
}

const psOut = dc(['ps', '-q', 'lb', 'web', 'api', 'worker', 'offsite', 'mail', 'db']).trim().split(/\r?\n/).filter(Boolean);
assert.ok(psOut.length >= 9);
for (const cid of psOut) {
  const raw = execFileSync('docker', ['inspect', cid], { encoding: 'utf8' });
  const info = JSON.parse(raw)[0];
  assert.equal(info.HostConfig.ReadonlyRootfs, true, `${info.Name} ReadonlyRootfs not true`);
  assert.ok(info.HostConfig.CapDrop?.includes('ALL'), `${info.Name} missing cap_drop: [ALL]`);
  assert.ok(info.HostConfig.SecurityOpt?.includes('no-new-privileges:true'), `${info.Name} missing no-new-privileges:true`);
}

const rootRes = await fetch(`${BASE}/`);
assert.equal(rootRes.status, 200);
const healthRes = await fetch(`${BASE}/api/health`);
assert.equal(healthRes.status, 200);

console.log('PASS | Stage 2.1: web (uid!=0) and hardened containers (non-root, read_only, cap_drop ALL, no-new-privileges) verified and serving 8443');
