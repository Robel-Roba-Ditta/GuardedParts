import assert from 'node:assert/strict';
import { BASE, Client, clearLimits, dc, env, sleep, sql } from './lib.mjs';

const GRAFANA = `http://localhost:${env.GRAFANA_PORT || 3000}`;

// 1. Anonymous access to Grafana API and dashboard must be refused
const anonApi = await fetch(`${GRAFANA}/api/dashboards/uid/gp-security-ops`, { redirect: 'manual' });
assert.ok(anonApi.status === 401 || anonApi.status === 403, `Expected anonymous Grafana API 401/403, got ${anonApi.status}`);
const anonUi = await fetch(`${GRAFANA}/d/gp-security-ops`, { redirect: 'manual' });
assert.equal(anonUi.status, 302);
assert.match(anonUi.headers.get('location') || '', /^\/login(?:\?|$)/);

// 2. Loki must NOT be published on the host
const psLines = dc(['ps', '--format', 'json']).trim().split('\n').map((l) => JSON.parse(l));
const lokiPs = psLines.find((s) => s.Service === 'loki');
assert.ok(lokiPs && !(lokiPs.Publishers?.some((p) => p.PublishedPort)), 'Loki port unexpectedly published to host');

// 3. Authenticate to Grafana with generated password from .env
const gUser = env.GRAFANA_ADMIN_USER || 'admin';
const gPass = env.GRAFANA_ADMIN_PASSWORD;
assert.ok(gPass && gPass.length >= 16, 'GRAFANA_ADMIN_PASSWORD missing in .env');
const authHdr = 'Basic ' + Buffer.from(`${gUser}:${gPass}`).toString('base64');

const dashRes = await fetch(`${GRAFANA}/api/dashboards/uid/gp-security-ops`, { headers: { authorization: authHdr } });
assert.equal(dashRes.status, 200, `Grafana dashboard fetch failed: ${dashRes.status}`);
const dash = await dashRes.json();
const titles = (dash.dashboard?.panels || []).map((p) => p.title);
for (const expected of ['Failed Logins (24h)', 'Account Lockouts (24h)', 'Privilege & Role Changes (24h)', 'Security Alerts & Escalations (24h)', 'Backup Jobs OK (24h)']) {
  assert.ok(titles.includes(expected), `Missing panel "${expected}" in dashboard`);
}

// 4. Verify >= 2 provisioned alert rules exist cleanly
const rulesRes = await fetch(`${GRAFANA}/api/v1/provisioning/alert-rules`, { headers: { authorization: authHdr } });
assert.equal(rulesRes.status, 200);
const rules = await rulesRes.json();
assert.ok(Array.isArray(rules) && rules.length >= 2, `Expected >=2 provisioned alert rules, got ${rules.length}`);
assert.ok(rules.some((r) => r.uid === 'gp-failed-logins'));
assert.ok(rules.some((r) => r.uid === 'gp-critical-backup-tamper'));

// 5. Generate live events and confirm all 3 streams (audit-db, api, nginx/alloy) appear in Loki within 60s
clearLimits();
const probeUser = `loki.probe.${Date.now().toString(36)}`;
const loginRes = await new Client().req('POST', 'auth/login', { username: probeUser, password: 'Wrong-Password-1234!' });
assert.equal(loginRes.status, 401);
// Also confirm source-of-truth AuditLog recorded probeUser cleanly
assert.equal(Number(sql(`SELECT count(*) FROM "AuditLog" WHERE username='${probeUser}' AND action='login' AND result='failed'`)), 1);

async function queryLoki(expr, matchText) {
  const fullExpr = matchText ? `${expr} |= ${JSON.stringify(matchText)}` : expr;
  const r = await fetch(`${GRAFANA}/api/ds/query`, {
    method: 'POST',
    headers: { authorization: authHdr, 'content-type': 'application/json' },
    body: JSON.stringify({
      from: 'now-1h',
      to: 'now+5m',
      queries: [{ refId: 'A', datasource: { type: 'loki', uid: 'loki' }, expr: fullExpr, maxLines: 50 }],
    }),
  });
  if (!r.ok) return false;
  const j = await r.json();
  const vals = j.results?.A?.frames?.[0]?.data?.values || [];
  return vals.some((col) => Array.isArray(col) && col.length > 0 && (!matchText || col.some((v) => String(v).includes(matchText))));
}

const deadline = Date.now() + 55_000;
let foundAudit = false, foundApi = false, foundNginx = false;
while (Date.now() < deadline && (!foundAudit || !foundApi || !foundNginx)) {
  if (!foundAudit) foundAudit = await queryLoki('{job="guardedparts-audit"}', probeUser);
  if (!foundApi) foundApi = await queryLoki('{job="guardedparts-api"}', probeUser);
  if (!foundNginx) foundNginx = await queryLoki('{job="guardedparts-nginx"}', '/api/auth/login');
  if (!foundAudit || !foundApi || !foundNginx) await sleep(1500);
}
assert.ok(foundAudit, `AuditLog event "${probeUser}" did not reach Loki within 55s`);
assert.ok(foundApi, `Inline API event "${probeUser}" did not reach Loki within 55s`);
assert.ok(foundNginx, 'Nginx syslog event via Alloy did not reach Loki within 55s');

console.log(`PASS | Stage 6.4: Loki + Alloy + Grafana verified (anon blocked, ${titles.length} dashboard panels, ${rules.length} alert rules, audit-db + api + nginx logs ingested < 55s)`);
