import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { BASE, clearLimits, dc, signIn, sleep, stepUpAndDo } from './lib.mjs';

clearLimits();

// 1. Verify lb, 2 web replicas, 2 api replicas, healthchecks, and restart policies
const psLines = dc(['ps', '--format', 'json']).trim().split('\n').map((l) => JSON.parse(l));
const webIds = psLines.filter((s) => s.Service === 'web' && s.State === 'running').map((s) => s.Name);
const apiIds = psLines.filter((s) => s.Service === 'api' && s.State === 'running').map((s) => s.Name);
assert.equal(webIds.length, 2, `Expected 2 running web replicas, got ${JSON.stringify(webIds)}`);
assert.equal(apiIds.length, 2, `Expected 2 running api replicas, got ${JSON.stringify(apiIds)}`);

for (const name of ['guardedparts-lb-1', ...webIds, ...apiIds, 'guardedparts-worker-1', 'guardedparts-db-1']) {
  const inspect = JSON.parse(execFileSync('docker', ['inspect', name], { encoding: 'utf8' }))[0];
  assert.equal(inspect.HostConfig.RestartPolicy.Name, 'unless-stopped', `${name} missing restart policy`);
  assert.ok(inspect.Config.Healthcheck?.Test?.length > 0, `${name} missing healthcheck`);
}

const { client: tech } = await signIn('samuel.tech');
const { client: admin } = await signIn('abel.admin');

async function burstRequests(n) {
  // Open fresh connections (Connection: close) across the LB pool to verify every surviving replica answers 200 OK
  for (let i = 0; i < n; i++) {
    const h = await fetch(`${BASE}/api/health`, { headers: { connection: 'close' } });
    assert.equal(h.status, 200, `Health probe ${i} returned ${h.status}`);
    const p = await tech.req('GET', 'parts', undefined, { headers: { connection: 'close' } });
    assert.equal(p.status, 200, `Authenticated /api/parts probe ${i} returned ${p.status}`);
  }
}

// 2. Failover test 1: stop one web proxy replica (web-2), confirm zero downtime via lb -> web-1
const victimWeb = webIds.sort()[1];
execFileSync('docker', ['stop', '-t', '2', victimWeb]);
try {
  await burstRequests(8);
} finally {
  execFileSync('docker', ['start', victimWeb]);
}
for (let i = 0; i < 20; i++) {
  const st = execFileSync('docker', ['inspect', '--format', '{{.State.Health.Status}}', victimWeb], { encoding: 'utf8' }).trim();
  if (st === 'healthy') break;
  await sleep(1000);
}

// 3. Failover test 2: stop one API replica (api-2), confirm zero downtime via web -> api-1
const victimApi = apiIds.sort()[1];
execFileSync('docker', ['stop', '-t', '2', victimApi]);
try {
  await burstRequests(8);
} finally {
  execFileSync('docker', ['start', victimApi]);
}
for (let i = 0; i < 20; i++) {
  const st = execFileSync('docker', ['inspect', '--format', '{{.State.Health.Status}}', victimApi], { encoding: 'utf8' }).trim();
  if (st === 'healthy') break;
  await sleep(1000);
}

// 4. Measure end-to-end backup + restore-test duration (RTO compensating check for single-host DB)
const beforeId = Math.max(0, ...(await admin.req('GET', 'backups')).body.map((r) => r.id));
const rtStart = Date.now();
const rRes = await stepUpAndDo(admin, 'abel.admin', 'POST', 'backups', { type: 'restore-test' });
assert.equal(rRes.status, 201, rRes.text);
let rRun;
for (let i = 0; i < 60; i++) {
  rRun = (await admin.req('GET', 'backups')).body.find((r) => r.id > beforeId && r.type === 'restore-test');
  if (rRun?.status === 'ok' || rRun?.status === 'failed') break;
  await sleep(500);
}
assert.equal(rRun?.status, 'ok', `Restore drill failed: ${JSON.stringify(rRun)}`);
const restoreSec = Math.max(1, Math.round((Date.now() - rtStart) / 1000));
assert.ok(restoreSec < 7200, `Restore took ${restoreSec}s > 2h RTO`);

console.log(`PASS | Stage 6.5: Redundancy & failover verified (2 web replicas behind lb, 2 api replicas, zero-downtime failover on stop of ${victimWeb} and ${victimApi}, restore-test=${restoreSec}s < 7200s RTO)`);
