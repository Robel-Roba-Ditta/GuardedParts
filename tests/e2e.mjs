/**
 * End-to-end security tests against a running STAGING stack. Destructive: never point it at real data.
 *   NODE_EXTRA_CA_CERTS=certs/ca.crt node tests/e2e.mjs            (from the project root)
 * Each check is tagged with the course requirement IDs in docs/requirements.json that it exercises.
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import tls from 'node:tls';

const ENV_FILE = process.env.E2E_ENV ?? '.env.staging';
const PROJECT = process.env.E2E_PROJECT ?? 'guardedparts-staging';
assert.notEqual(PROJECT, 'guardedparts', 'Refusing to run destructive tests against the main project');
const env = Object.fromEntries(
  fs.readFileSync(ENV_FILE, 'utf8').split('\n').filter((l) => l.includes('=') && !l.startsWith('#'))
    .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).trim()]),
);
const BASE = env.APP_ORIGIN;
const MAIL = `http://localhost:${env.MAIL_PORT}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Test accounts get fresh random passwords on every run.
const throwaway = () => `Qz7-${crypto.randomBytes(9).toString('base64url')}-vk`;
const pw = { first: throwaway(), reset: throwaway(), changed: throwaway() };

// ---------------------------------------------------------------- infrastructure helpers
function dc(args, { env: extra, input, allowFail } = {}) {
  try {
    return execFileSync('docker', ['compose', '-p', PROJECT, '--env-file', ENV_FILE, ...args],
      { encoding: 'utf8', env: { ...process.env, ...extra }, input, stdio: ['pipe', 'pipe', 'pipe'], maxBuffer: 64e6 });
  } catch (e) {
    if (allowFail) return `FAILED ${e.stdout}${e.stderr}`;
    throw new Error(`docker compose ${args.slice(0, 4).join(' ')}: ${String(e.stderr).slice(-400)}`);
  }
}
const psql = ['exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', 'guardedparts', '-v', 'ON_ERROR_STOP=1', '-tAc'];
const sql = (q) => dc([...psql, q]).trim().replace(/\r/g, '');
const clearLimits = () => sql(`DELETE FROM "RateHit" WHERE key NOT LIKE 'config:%'`);

async function waitFor(what, fn, seconds = 90) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const v = await fn().catch(() => undefined);
    if (v) return v;
    if (Date.now() > end) throw new Error(`Timed out waiting for ${what}`);
    await sleep(1500);
  }
}
const healthy = () => waitFor('API health', async () => (await fetch(`${BASE}/api/health`)).ok);

async function mails(to) {
  const r = await (await fetch(`${MAIL}/api/v1/search?limit=200&query=${encodeURIComponent(`to:${to}`)}`)).json();
  const out = [];
  for (const m of r.messages ?? []) {
    const full = await (await fetch(`${MAIL}/api/v1/message/${m.ID}`)).json();
    out.push({ subject: full.Subject, text: full.Text });
  }
  return out;
}
const tokenFor = (to, path) => waitFor(`mail ${path} to ${to}`, async () => {
  for (const m of await mails(to)) {
    const t = m.text.match(new RegExp(`/${path}#([A-Za-z0-9_-]+)`));
    if (t) return t[1];
  }
}, 20);

// ---------------------------------------------------------------- HTTP client and users
class Client {
  jar = {};
  async req(method, path, body, o = {}) {
    const headers = { ...o.headers };
    const cookies = Object.entries(this.jar)
      .filter(([n]) => n !== '__Secure-refresh' || path.startsWith('auth/'))
      .map(([n, v]) => `${n}=${v}`).join('; ');
    if (cookies) headers.cookie = cookies;
    if (this.jar['__Host-csrf'] && o.csrf !== false) headers['x-csrf-token'] = this.jar['__Host-csrf'];
    let payload = body;
    if (body !== undefined && !(body instanceof FormData)) {
      headers['content-type'] = 'application/json';
      payload = typeof body === 'string' ? body : JSON.stringify(body);
    }
    for (let attempt = 0; ; attempt++) {
      const res = await fetch(`${BASE}/api/${path}`, { method, headers, body: payload, redirect: 'manual' });
      const raw = Buffer.from(await res.arrayBuffer());
      let json;
      try { json = JSON.parse(raw); } catch { /* not JSON */ }
      // A non-JSON 429 is the proxy throttle, not the application: wait and retry.
      if (res.status === 429 && !json && attempt < 30) { await sleep(2500); continue; }
      const setCookies = res.headers.getSetCookie();
      for (const c of setCookies) {
        const kv = c.split(';')[0];
        const i = kv.indexOf('=');
        if (kv.slice(i + 1)) this.jar[kv.slice(0, i)] = kv.slice(i + 1);
        else delete this.jar[kv.slice(0, i)];
      }
      return { status: res.status, body: json, raw, text: raw.toString(), headers: res.headers, setCookies };
    }
  }
}

const base32 = (s) => {
  const bits = [...s].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  return Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
};
function totp(secret, step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', base32(secret)).update(msg).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

const users = {};
/** Each code works once, so wait for a step that has not been used. */
async function nextCode(u) {
  for (;;) {
    const now = Math.floor(Date.now() / 30000);
    // The previous step is still accepted, but not if the window is about to roll over while the request travels.
    const oldest = Date.now() % 30000 < 24000 ? now - 1 : now;
    const step = Math.max((u.lastStep ?? 0) + 1, oldest);
    if (step <= now + 1) {
      u.lastStep = step;
      return totp(u.secret, step);
    }
    await sleep(2000);
  }
}

async function signIn(u) {
  const c = new Client();
  const r = await c.req('POST', 'auth/login', { username: u.name, password: u.password });
  assert.equal(r.status, 201, `login ${u.name}: ${r.text}`);
  if (r.body.next === 'enroll') {
    const s = await c.req('POST', 'auth/mfa/setup', {});
    u.secret = s.body.secret;
    u.lastStep = 0;
  }
  const v = await c.req('POST', 'auth/mfa/verify', { code: await nextCode(u) });
  assert.equal(v.status, 201, `mfa ${u.name}: ${v.text}`);
  if (v.body.backupCodes) u.backupCodes = v.body.backupCodes;
  u.client = c;
  return c;
}

/** Calls as a signed-in user, answering step-up prompts the way the web page does. */
async function as(u, method, path, body) {
  let r = await u.client.req(method, path, body);
  if (r.status === 401) { await signIn(u); r = await u.client.req(method, path, body); }
  if (r.body?.code === 'STEP_UP') {
    const s = await u.client.req('POST', 'auth/step-up', { code: await nextCode(u) });
    assert.equal(s.status, 201, `step-up: ${s.text}`);
    r = await u.client.req(method, path, body);
  }
  return r;
}
const ok = async (u, method, path, body) => {
  const r = await as(u, method, path, body);
  assert.ok(r.status < 300, `${u.name} ${method} ${path} -> ${r.status} ${r.text.slice(0, 200)}`);
  return r.body ?? r;
};
const refused = async (u, method, path, body, status = 403) => {
  const r = await as(u, method, path, body);
  assert.equal(r.status, status, `${u.name} ${method} ${path} expected ${status}, got ${r.status} ${r.text.slice(0, 200)}`);
  return r.body;
};

// ---------------------------------------------------------------- check registry
const results = [];
async function check(ids, name, fn) {
  try {
    await fn();
    results.push({ ids: [ids].flat(), name, ok: true });
    console.log(`PASS  ${[ids].flat().join(',')}  ${name}`);
  } catch (e) {
    results.push({ ids: [ids].flat(), name, ok: false, error: e.message });
    console.log(`FAIL  ${[ids].flat().join(',')}  ${name}\n      ${e.message.split('\n').join('\n      ')}`);
  }
}
const logged = (action, result = 'ok') =>
  assert.ok(Number(sql(`SELECT count(*) FROM "AuditLog" WHERE action='${action}' AND result='${result}'`)) > 0, `no log: ${action} ${result}`);
const alerted = (type) => assert.ok(Number(sql(`SELECT count(*) FROM "Alert" WHERE type='${type}'`)) > 0, `no alert: ${type}`);

// ================================================================ run
await healthy();
clearLimits();
const seed = env.SEED_PASSWORD;
for (const [key, name, role] of [['admin', 'abel.admin', 'ADMIN'], ['auditor', 'sara.auditor', 'AUDITOR'], ['manager', 'hana.manager', 'MANAGER'], ['keeper', 'dawit.store', 'STOREKEEPER'], ['tech', 'samuel.tech', 'TECHNICIAN']])
  users[key] = { name, role, password: seed, email: `${name}@guardedparts.local` };
const { admin, auditor, manager, keeper, tech } = users;
const id = (u) => Number(sql(`SELECT id FROM "User" WHERE username='${u.name}'`));

// ---------------- transport and headers
await check('4.3-1', 'HSTS, CSP, nosniff, frame and referrer headers on pages and API', async () => {
  for (const url of [`${BASE}/`, `${BASE}/api/health`]) {
    const h = (await fetch(url)).headers;
    assert.match(h.get('strict-transport-security'), /max-age=31536000/);
    assert.match(h.get('content-security-policy'), /default-src 'self'.*frame-ancestors 'none'/);
    assert.equal(h.get('x-content-type-options'), 'nosniff');
    assert.equal(h.get('x-frame-options'), 'DENY');
    assert.equal(h.get('referrer-policy'), 'no-referrer');
  }
});
await check(['1.3-4', '4.4-1'], 'HTTP redirects to HTTPS; TLS 1.3 used; TLS 1.1 refused', async () => {
  const r = await fetch(`http://localhost:${env.HTTP_PORT}/api/auth/login`, { redirect: 'manual' });
  assert.equal(r.status, 301);
  assert.match(r.headers.get('location'), /^https:/);
  const connect = (opts) => new Promise((resolve, reject) => {
    const s = tls.connect({ host: 'localhost', port: Number(env.HTTPS_PORT), ca: fs.readFileSync('certs/ca.crt'), ...opts },
      () => { resolve(s.getProtocol()); s.end(); });
    s.on('error', reject);
  });
  assert.equal(await connect({}), 'TLSv1.3');
  await assert.rejects(connect({ minVersion: 'TLSv1', maxVersion: 'TLSv1.1' }));
});

// ---------------- every endpoint requires authentication
const PUBLIC = ['GET health', 'GET auth/challenge', ...['register', 'verify-email', 'login', 'mfa/recover', 'mfa/reset', 'password/forgot', 'password/reset', 'refresh', 'phish-click'].map((p) => `POST auth/${p}`)];
const routes = [...new Set([...dc(['logs', 'api']).matchAll(/Mapped \{\/api\/([^,]+), (\w+)\}/g)].map((m) => `${m[2]} ${m[1]}`))];
await check(['4.5-1', '1.1-2'], `all ${routes.length - PUBLIC.length} non-public routes reject anonymous callers`, async () => {
  assert.ok(routes.length > 40, `only ${routes.length} routes found`);
  const anon = new Client();
  for (const route of routes.filter((r) => !PUBLIC.includes(r))) {
    const [method, path] = route.split(' ');
    const r = await anon.req(method, path.replace(/:\w+/g, '1'), method === 'GET' ? undefined : {});
    assert.equal(r.status, 401, `${route} answered ${r.status}`);
  }
});
await check('4.5-4', 'every mapped route is documented and only the web and mail UI ports are published', async () => {
  const doc = fs.readFileSync('docs/api.md', 'utf8');
  for (const route of routes) assert.ok(doc.includes(`\`${route.replace(' ', ' /api/')}\``), `undocumented: ${route}`);
  const published = dc(['ps', '--format', 'json']).trim().split('\n').map((l) => JSON.parse(l))
    .filter((s) => s.Publishers?.some((p) => p.PublishedPort)).map((s) => s.Service);
  assert.deepEqual([...new Set(published)].sort(), ['grafana', 'mail', 'web']);
});

// ---------------- MFA
await check(['1.5-1', '1.5-2'], 'password is only the first factor: nothing is reachable before the authenticator code', async () => {
  const c = new Client();
  const r = await c.req('POST', 'auth/login', { username: tech.name, password: seed });
  assert.equal(r.body.next, 'enroll');
  const denied = await c.req('GET', 'parts');
  assert.equal(denied.status, 401);
  assert.equal(denied.body.code, 'MFA');
});
await check(['1.5-2', '1.5-3'], 'all five demo accounts enrol TOTP and receive backup codes', async () => {
  for (const u of Object.values(users)) {
    await signIn(u);
    assert.equal(u.backupCodes.length, 8);
  }
});
await check('1.5-2', 'a wrong or already used code is rejected', async () => {
  const c = new Client();
  await c.req('POST', 'auth/login', { username: keeper.name, password: seed });
  assert.equal((await c.req('POST', 'auth/mfa/verify', { code: '000000' })).status, 401);
  assert.equal((await c.req('POST', 'auth/mfa/verify', { code: totp(keeper.secret, keeper.lastStep) })).status, 401);
});
await check('1.5-3', 'a backup code signs in exactly once', async () => {
  const code = keeper.backupCodes[0];
  const login = async () => {
    const c = new Client();
    await c.req('POST', 'auth/login', { username: keeper.name, password: seed });
    return c.req('POST', 'auth/mfa/verify', { code });
  };
  assert.equal((await login()).status, 201);
  assert.equal((await login()).status, 401);
});
await check('1.3-2', 'passwords are stored as salted Argon2id hashes only', async () => {
  const hashes = sql(`SELECT "passwordHash" FROM "User"`).split('\n');
  assert.ok(hashes.every((h) => h.startsWith('$argon2id$')));
  assert.equal(new Set(hashes).size, hashes.length, 'same password produced the same hash');
  assert.ok(!sql(`SELECT * FROM "User"`).includes(seed));
});

// ---------------- RBAC
await check(['1.1-1', '1.1-2'], 'five job roles with different least-privilege permissions', async () => {
  const perms = {};
  for (const u of Object.values(users)) perms[u.role] = (await ok(u, 'GET', 'account')).user.permissions;
  assert.equal(new Set(Object.values(perms).map(String)).size, 5);
  assert.ok(!perms.ADMIN.includes('stock.move') && !perms.ADMIN.includes('logs.read'));
});
await check(['1.1-2', '2.3-3'], 'actions outside a role are refused by the server', async () => {
  await refused(tech, 'POST', 'parts/1/movements', { kind: 'RECEIVE', quantity: 1, note: 'x', reference: '' });
  await refused(auditor, 'POST', 'parts', {});
  await refused(keeper, 'POST', 'adjustments/1/decision', { approve: true });
  for (const u of [admin, manager, tech, keeper]) await refused(u, 'GET', 'logs');
  logged('authorization', 'denied');
});

const decide = (u, rid, approve) => as(u, 'POST', `role-requests/${rid}/decision`, { approve });
const requestRole = async (by, toRole, userId) => {
  await ok(by, 'POST', 'role-requests', { toRole, userId, reason: 'Covering the night shift in the store' });
  return Number(sql(`SELECT max(id) FROM "RoleRequest"`));
};
await check(['1.1-3', '1.1-4'], 'role is requested, approved by another person and takes effect', async () => {
  const rid = await requestRole(tech, 'STOREKEEPER');
  await refused(tech, 'POST', `role-requests/${rid}/decision`, { approve: true });
  assert.equal((await decide(admin, rid, true)).status, 201);
  assert.equal((await tech.client.req('GET', 'account')).status, 401, 'old session must end on role change');
  await signIn(tech);
  assert.equal((await ok(tech, 'GET', 'account')).user.role, 'STOREKEEPER');
});
await check(['1.1-3', '1.1-7'], 'auditor access review revokes a role back to Technician', async () => {
  await ok(auditor, 'POST', `access-reviews/${id(tech)}`, { keep: false });
  await signIn(tech);
  assert.equal((await ok(tech, 'GET', 'account')).user.role, 'TECHNICIAN');
});
await check('1.1-5', 'nobody can approve a request they filed or benefit from', async () => {
  const filed = await requestRole(admin, 'STOREKEEPER', id(tech));
  assert.equal((await decide(admin, filed, true)).status, 403);
  assert.equal((await decide(auditor, filed, false)).status, 201);
  const own = await requestRole(auditor, 'ADMIN');
  assert.equal((await decide(auditor, own, true)).status, 403);
  assert.equal((await decide(admin, own, true)).status, 403, 'privileged roles need the auditor');
});
await check(['1.1-5', '2.5-1'], 'privileged role needs the Security Auditor and raises an escalation alert', async () => {
  const rid = await requestRole(keeper, 'MANAGER');
  assert.equal((await decide(admin, rid, true)).status, 403);
  assert.equal((await decide(auditor, rid, true)).status, 201);
  alerted('privilege-escalation');
  const back = await requestRole(admin, 'STOREKEEPER', id(keeper));
  assert.equal((await decide(auditor, back, true)).status, 201);
  await signIn(keeper);
});
await check('1.1-6', 'every role request, decision and revocation is in the audit trail', async () => {
  for (const a of ['role.requested', 'role.approved', 'role.declined', 'access.revoked']) logged(a);
});
await check('1.1-7', 'quarterly review flags overdue and stale accounts until confirmed', async () => {
  sql(`UPDATE "User" SET "roleReviewedAt"=now()-interval '100 days', "lastLoginAt"=now()-interval '100 days' WHERE username='${manager.name}'`);
  let row = (await ok(auditor, 'GET', 'users')).find((u) => u.username === manager.name);
  assert.ok(row.reviewDue && row.stale);
  await ok(auditor, 'POST', `access-reviews/${row.id}`, { keep: true });
  row = (await ok(auditor, 'GET', 'users')).find((u) => u.username === manager.name);
  assert.ok(!row.reviewDue);
  await signIn(manager);
});

// ---------------- stock flows and input handling
const partId = Number(sql(`SELECT id FROM "Part" WHERE "partNumber"='BRG-6204'`));
const stockOf = () => Number(sql(`SELECT stock FROM "Part" WHERE id=${partId}`));
await check(['2.1-2'], 'receive, request, approve, issue and adjust keep a sealed running balance', async () => {
  const start = stockOf();
  await ok(keeper, 'POST', `parts/${partId}/movements`, { kind: 'RECEIVE', quantity: 5, note: 'Delivery', reference: 'GRN-1' });
  await ok(tech, 'POST', 'requests', { partId, quantity: 2, purpose: 'Line 2 conveyor' });
  const rid = Number(sql(`SELECT max(id) FROM "PartRequest"`));
  await refused(keeper, 'POST', `requests/${rid}/issue`, undefined, 409);
  await ok(manager, 'POST', `requests/${rid}/decision`, { approve: true });
  await ok(keeper, 'POST', `requests/${rid}/issue`, {});
  await ok(keeper, 'POST', 'adjustments', { partId, delta: -1, reason: 'One damaged' });
  const aid = Number(sql(`SELECT max(id) FROM "Adjustment"`));
  await ok(manager, 'POST', `adjustments/${aid}/decision`, { approve: true });
  assert.equal(stockOf(), start + 5 - 2 - 1);
  const card = await ok(manager, 'GET', `parts/${partId}`);
  assert.ok(card.entries.every((e) => e.verified));
  for (const a of ['stock.receive', 'request.approved', 'stock.issue', 'adjustment.approved']) logged(a);
});
await check('4.1-1', 'server rejects bad values, unknown fields and impossible stock', async () => {
  await refused(keeper, 'POST', `parts/${partId}/movements`, { kind: 'RECEIVE', quantity: -5, note: 'x', reference: '' }, 400);
  await refused(keeper, 'POST', `parts/${partId}/movements`, { kind: 'ISSUE', quantity: 1, note: 'x', reference: '' }, 400);
  await refused(manager, 'POST', 'parts', { partNumber: 'bad number', name: '', category: 'c', unit: 'u', price: -1, location: 'nowhere', reorderLevel: 1, supplier: '' }, 400);
  await refused(tech, 'POST', 'requests', { partId, quantity: 1, purpose: 'x', status: 'APPROVED' }, 400);
  await ok(keeper, 'POST', 'adjustments', { partId, delta: -100000, reason: 'Too much' });
  const aid = Number(sql(`SELECT max(id) FROM "Adjustment"`));
  await refused(manager, 'POST', `adjustments/${aid}/decision`, { approve: true }, 409);
});
await check('4.1-2', 'SQL injection strings are treated as data', async () => {
  const parts = sql(`SELECT count(*) FROM "Part"`);
  const r = await new Client().req('POST', 'auth/login', { username: "' OR '1'='1' --", password: "' OR '1'='1" });
  assert.equal(r.status, 401);
  assert.equal((await ok(auditor, 'GET', `logs?user=${encodeURIComponent("' OR '1'='1")}`)).total, 0);
  await refused(manager, 'GET', `parts/${encodeURIComponent('1;DROP TABLE "Part"')}`, undefined, 400);
  assert.equal(sql(`SELECT count(*) FROM "Part"`), parts);
  for (const f of fs.readdirSync('backend/src')) assert.ok(!fs.readFileSync(`backend/src/${f}`, 'utf8').includes('RawUnsafe'), `raw query in ${f}`);
});
const markup = '<img src=x onerror=alert(1)>';
await check('4.1-3', 'markup is returned as inert JSON and spreadsheet formulas are neutralised', async () => {
  await ok(manager, 'POST', 'parts', { partNumber: 'XSS-001', name: markup, category: 'Test', unit: 'piece', price: 1, location: 'Z-01-1', reorderLevel: 0, supplier: '=HYPERLINK("x")' });
  await ok(manager, 'POST', 'parts', { partNumber: 'CSV-001', name: '=1+1', category: 'Test', unit: 'piece', price: 1, location: 'Z-01-2', reorderLevel: 0, supplier: '' });
  const r = await manager.client.req('GET', 'parts');
  assert.match(r.headers.get('content-type'), /application\/json/);
  const csv = await manager.client.req('GET', 'reports/stock.csv?kind=stock');
  assert.ok(csv.text.includes(`"'=1+1"`), 'formula not neutralised');
  logged('report.exported');
});
const png = Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), crypto.randomBytes(200)]);
const upload = (buf, name, type) => {
  const f = new FormData();
  f.append('file', new Blob([buf], { type }), name);
  return as(manager, 'POST', `parts/${partId}/file`, f);
};
await check('4.1-4', 'uploads are allow-listed by content and size', async () => {
  assert.equal((await upload(Buffer.from('<html><script>alert(1)</script>'), 'a.png', 'image/png')).status, 400);
  assert.equal((await upload(Buffer.concat([png, Buffer.alloc(2.5 * 1024 * 1024)]), 'big.png', 'image/png')).status, 413);
  assert.equal((await upload(png, '../../evil.html', 'text/html')).status, 201);
  const d = await manager.client.req('GET', `parts/${partId}/file`);
  assert.deepEqual(d.raw, png);
  assert.equal(d.headers.get('content-disposition'), 'attachment; filename="BRG-6204.png"');
});
await check('4.4-1', 'uploaded files and authenticator secrets are encrypted at rest', async () => {
  const head = dc(['exec', '-T', 'api', 'node', '-e', `process.stdout.write(require('fs').readFileSync('/data/part-${partId}.bin').toString('hex'))`]);
  assert.ok(!head.includes('89504e470d0a1a0a'), 'file stored in clear');
  assert.ok(!sql(`SELECT "totpSecret" FROM "User" WHERE "totpSecret" IS NOT NULL`).includes(tech.secret));
});
await check('4.4-1', 'names and email addresses are encrypted in the database and readable in the application', async () => {
  const stored = sql(`SELECT "fullName"||'|'||email FROM "User"`).split('\n');
  assert.ok(stored.every((r) => /^enc:[A-Za-z0-9+/=]+\|enc:[A-Za-z0-9+/=]+$/.test(r)), 'personal data stored in clear');
  assert.equal((await ok(tech, 'GET', 'account')).user.fullName, 'Samuel Tadesse');
});

// ---------------- errors
await check(['4.2-1', '4.2-2'], 'users get a generic message with a reference; detail stays in server logs', async () => {
  dc(['exec', '-T', 'api', 'node', '-e', `require('fs').unlinkSync('/data/part-${partId}.bin')`]);
  const r = await as(manager, 'GET', `parts/${partId}/file`);
  assert.equal(r.status, 500);
  const ref = r.body.message.match(/reference (\S+) to/)[1];
  assert.doesNotMatch(r.text, /ENOENT|\/data|\bat \w|prisma/i);
  const logs = dc(['logs', 'api']);
  assert.ok(logs.includes(ref) && logs.includes('ENOENT'), 'detail missing from server log');
  const bad = await new Client().req('POST', 'auth/login', '{"username":');
  assert.equal(bad.status, 400);
  assert.doesNotMatch(bad.text, /SyntaxError|node_modules/);
  logged('service.failure', 'failed');
});

// ---------------- registration and recovery
clearLimits();
const meron = { name: 'meron.alemu', email: 'meron.alemu@example.com', password: pw.first, role: 'TECHNICIAN' };
/** Solves the built-in CAPTCHA the way the registration page does. */
async function captcha() {
  const c = (await new Client().req('GET', 'auth/challenge')).body;
  if (c.minSubmitMs) await new Promise((r) => setTimeout(r, c.minSubmitMs + 100));
  for (let n = 0; ; n++)
    if (crypto.createHash('sha256').update(`${c.salt}:${n}`).digest().readUInt32BE(0) >>> (32 - c.bits) === 0) return `${c.salt}.${c.expires}.${c.signature}.${n}`;
}
const register = async (extra) => new Client().req('POST', 'auth/register',
  { username: meron.name, email: meron.email, fullName: 'Meron Alemu', password: meron.password, captcha: await captcha(), ...extra });
await check('1.2-3', 'registration needs a solved, single-use challenge', async () => {
  const bot = { username: 'bot.account', email: 'bot@example.com', password: pw.first };
  assert.equal((await register({ ...bot, captcha: undefined })).status, 400, 'no answer accepted');
  assert.equal((await register({ ...bot, captcha: 'forged.9999999999999.abc.1' })).status, 400, 'forged challenge accepted');
  const once = await captcha();
  assert.equal((await register({ ...bot, captcha: once })).status, 201);
  assert.equal((await register({ ...bot, captcha: once })).status, 400, 'challenge reused');
  clearLimits();
});
await check('1.2-1', 'registration takes only four fields; a role cannot be self-assigned', async () => {
  assert.equal((await register({ role: 'ADMIN' })).status, 400);
  assert.equal((await register({ username: 'system' })).status, 400);
});
await check('1.3-1', 'short, common, personal and breached passwords are rejected', async () => {
  for (const password of ['Ab1!', 'MyPassword-2026!', 'Meron-Alemu-2026!']) assert.equal((await register({ password })).status, 400, password);
  const breached = await register({ password: 'P@ssw0rd1234!', username: 'breach.probe', email: 'breach.probe@example.com' });
  assert.equal(breached.status, 400);
  assert.match(breached.body.message, /breach/i);
});
await check('1.2-2', 'account cannot sign in until the emailed link is confirmed', async () => {
  clearLimits();
  assert.equal((await register({})).status, 201);
  const before = await new Client().req('POST', 'auth/login', { username: meron.name, password: meron.password });
  assert.equal(before.status, 403);
  const token = await tokenFor(meron.email, 'verify');
  assert.equal((await new Client().req('POST', 'auth/verify-email', { token })).status, 201);
  assert.equal((await new Client().req('POST', 'auth/verify-email', { token })).status, 400, 'link reused');
  await signIn(meron);
  assert.equal((await ok(meron, 'GET', 'account')).user.role, 'TECHNICIAN');
});
await check('1.2-4', 'profile name can be updated; identity and role fields cannot', async () => {
  await ok(meron, 'PUT', 'account/profile', { fullName: 'Meron A. Alemu' });
  await refused(meron, 'PUT', 'account/profile', { fullName: 'Meron', role: 'ADMIN' }, 400);
  logged('profile.updated');
});
await check(['1.2-6', '1.3-5'], 'password reset needs the emailed link AND a second factor, then ends all sessions', async () => {
  const anon = new Client();
  await anon.req('POST', 'auth/password/forgot', { email: meron.email });
  const token = await tokenFor(meron.email, 'reset');
  const next = pw.reset;
  assert.equal((await anon.req('POST', 'auth/password/reset', { token, password: next })).status, 400);
  assert.equal((await anon.req('POST', 'auth/password/reset', { token, password: next, code: await nextCode(meron) })).status, 201);
  assert.equal((await meron.client.req('GET', 'account')).status, 401, 'old session survived');
  assert.equal((await new Client().req('POST', 'auth/login', { username: meron.name, password: meron.password })).status, 401);
  meron.password = next;
  await signIn(meron);
  logged('password.reset');
});
await check('1.3-5', 'password change needs the current password and signs out other devices', async () => {
  const other = await signIn({ ...meron, lastStep: meron.lastStep }).then((c) => c);
  meron.lastStep += 1;
  await signIn(meron);
  await refused(meron, 'PUT', 'account/password', { current: 'wrong', next: pw.changed }, 400);
  await ok(meron, 'PUT', 'account/password', { current: meron.password, next: pw.changed });
  meron.password = pw.changed;
  assert.equal((await other.req('GET', 'account')).status, 401);
  assert.equal((await meron.client.req('GET', 'account')).status, 200);
});

// ---------------- lockout and rate limits
await check(['1.3-3', '2.5-1'], 'five failures lock the account for 15 minutes and raise an alert', async () => {
  clearLimits();
  for (let i = 0; i < 5; i++) await new Client().req('POST', 'auth/login', { username: meron.name, password: 'wrong-guess' });
  assert.equal((await new Client().req('POST', 'auth/login', { username: meron.name, password: meron.password })).status, 401);
  const minutes = Number(sql(`SELECT extract(epoch FROM ("lockedUntil" - (now() at time zone 'utc')))/60 FROM "User" WHERE username='${meron.name}'`));
  assert.ok(minutes > 13 && minutes <= 15, `lock lasts ${minutes} minutes`);
  logged('account.locked');
  alerted('failed-logins');
});
await check('1.3-3', 'administrator unlock procedure works', async () => {
  await ok(admin, 'POST', `users/${id(meron)}/unlock`, {});
  await signIn(meron);
  logged('user.unlocked');
});
await check(['1.3-3', '1.3-6'], 'a burst of parallel guesses gets no more than five answers', async () => {
  await ok(admin, 'POST', `users/${id(meron)}/unlock`, {});
  clearLimits();
  const answers = () => Number(sql(`SELECT count(*) FROM "AuditLog" WHERE username='${meron.name}' AND action='login' AND result='failed'`));
  const before = answers();
  await Promise.all(Array.from({ length: 15 }, () => new Client().req('POST', 'auth/login', { username: meron.name, password: 'wrong-guess' })));
  assert.ok(answers() - before <= 5, `${answers() - before} guesses were answered`);
  clearLimits();
});
await check('1.1-5', 'an administrator cannot disable a Security Auditor', async () => {
  await refused(admin, 'POST', `users/${id(auditor)}/active`, { active: false });
  assert.equal(sql(`SELECT active FROM "User" WHERE username='${auditor.name}'`), 't');
});
await check('1.1-5', 'an access review closes waiting requests, so revoked access cannot be re-granted', async () => {
  await signIn(keeper);
  const rid = await requestRole(keeper, 'MANAGER');
  await refused(keeper, 'POST', 'role-requests', { toRole: 'ADMIN', reason: 'Second request while one is waiting' }, 409);
  await ok(auditor, 'POST', `access-reviews/${id(keeper)}`, { keep: false });
  assert.equal(sql(`SELECT status FROM "RoleRequest" WHERE id=${rid}`), 'DECLINED');
  sql(`UPDATE "User" SET role='STOREKEEPER' WHERE username='${keeper.name}'`);
  await signIn(keeper);
});
await check(['1.5-3', '1.4-6'], 'a backup-code sign-in cannot do sensitive actions without an authenticator code', async () => {
  await ok(admin, 'POST', `users/${id(meron)}/unlock`, {});
  clearLimits();
  const c = new Client();
  const first = await c.req('POST', 'auth/login', { username: meron.name, password: meron.password });
  assert.equal(first.status, 201, first.text);
  assert.equal((await c.req('POST', 'auth/mfa/verify', { code: meron.backupCodes.at(-1) })).status, 201);
  assert.equal((await c.req('POST', 'auth/mfa/backup-codes', {})).body.code, 'STEP_UP');
});
await check(['1.3-6', '4.5-2'], 'login, password-reset and registration endpoints are rate limited', async () => {
  const hammer = async (path, body, limit) => {
    clearLimits();
    let status;
    for (let i = 0; i <= limit; i++) status = (await new Client().req('POST', path, await body(i))).status;
    assert.equal(status, 429, `${path} not limited after ${limit}`);
  };
  await hammer('auth/login', () => ({ username: 'nobody.here', password: 'x' }), 20);
  await hammer('auth/password/forgot', () => ({ email: 'nobody@example.com' }), 5);
  // A taken username, so nothing is created: refused passwords have a separate, larger allowance.
  await hammer('auth/register', async () => ({ username: keeper.name, email: 'zz@example.com', fullName: 'Zed Zed', password: pw.first, captcha: await captcha() }), 5);
  await hammer('auth/register', () => ({ username: 'zz.limit', email: 'zz@example.com', fullName: 'Zed Zed', password: 'short' }), 30);
  clearLimits();
});
await check('4.5-2', 'request bodies are size limited at the API and the proxy', async () => {
  const c = new Client();
  assert.equal((await c.req('POST', 'auth/login', { username: 'a'.repeat(200_000), password: 'x' })).status, 413);
  assert.equal((await c.req('POST', 'auth/login', 'x'.repeat(4_000_000))).status, 413);
});

// ---------------- sessions
await check(['1.4-1', '1.4-2'], 'opaque tokens in HttpOnly Secure SameSite=Strict cookies; only hashes are stored', async () => {
  const c = new Client();
  await c.req('POST', 'auth/login', { username: manager.name, password: seed });
  const r = await c.req('POST', 'auth/mfa/verify', { code: await nextCode(manager) });
  const find = (n) => r.setCookies.find((s) => s.startsWith(`${n}=`));
  for (const n of ['__Host-access', '__Secure-refresh']) assert.match(find(n), /HttpOnly.*Secure.*SameSite=Strict|Secure.*HttpOnly|HttpOnly/);
  for (const s of r.setCookies) { assert.match(s, /Secure/); assert.match(s, /SameSite=Strict/); }
  assert.match(find('__Host-access'), /HttpOnly/);
  assert.match(find('__Secure-refresh'), /HttpOnly/);
  const hash = crypto.createHash('sha256').update(c.jar['__Host-access']).digest('hex');
  assert.equal(sql(`SELECT count(*) FROM "Session" WHERE "accessHash"='${hash}'`), '1');
  assert.equal(sql(`SELECT count(*) FROM "Session" WHERE "accessHash"='${c.jar['__Host-access']}'`), '0');
  const web = ['frontend/src/api.ts', 'frontend/src/main.tsx', 'frontend/src/ui.tsx', ...fs.readdirSync('frontend/src/pages').map((f) => `frontend/src/pages/${f}`)];
  // The one thing kept in browser storage is the light or dark display preference.
  for (const f of web)
    for (const line of fs.readFileSync(f, 'utf8').split('\n').filter((l) => /localStorage|sessionStorage/.test(l)))
      assert.match(line, /^(?!.*sessionStorage).*localStorage(\.(get|set)Item\('theme'|\.theme\b)/, `${f}: ${line.trim()}`);
});
await check('1.4-6', 'session identifier changes at MFA (no fixation) and the old one is dead', async () => {
  const c = new Client();
  await c.req('POST', 'auth/login', { username: manager.name, password: seed });
  const before = { ...c.jar };
  await c.req('POST', 'auth/mfa/verify', { code: await nextCode(manager) });
  assert.notEqual(c.jar['__Host-access'], before['__Host-access']);
  const attacker = new Client();
  attacker.jar = before;
  assert.equal((await attacker.req('GET', 'account')).status, 401);
});
await check('1.4-6', 'requests without the CSRF token or from another origin are refused', async () => {
  await signIn(manager);
  const body = { fullName: 'Hana Bekele' };
  assert.equal((await manager.client.req('PUT', 'account/profile', body, { csrf: false })).status, 403);
  assert.equal((await manager.client.req('PUT', 'account/profile', body, { headers: { origin: 'https://evil.example' } })).status, 403);
  assert.equal((await manager.client.req('PUT', 'account/profile', body)).status, 200);
});
const expire = (client, set) => sql(`UPDATE "Session" SET ${set} WHERE "accessHash"='${crypto.createHash('sha256').update(client.jar['__Host-access']).digest('hex')}'`);
await check('1.4-3', 'access token lasts 10 minutes; refresh rotates; a replayed refresh token kills the session', async () => {
  await signIn(manager);
  const c = manager.client;
  expire(c, `"accessExpires"=(now() at time zone 'utc')-interval '1 second'`);
  const stale = await c.req('GET', 'account');
  assert.equal(stale.body.code, 'REFRESH');
  const old = { ...c.jar };
  const r = await c.req('POST', 'auth/refresh', {});
  assert.equal(r.status, 201);
  assert.match(r.setCookies.find((s) => s.startsWith('__Host-access=')), /Max-Age=600/);
  assert.notEqual(c.jar['__Secure-refresh'], old['__Secure-refresh']);
  assert.equal((await c.req('GET', 'account')).status, 200);
  const thief = new Client();
  thief.jar = old;
  assert.equal((await thief.req('POST', 'auth/refresh', {})).status, 401);
  assert.equal((await c.req('GET', 'account')).status, 401);
  alerted('token-reuse');
});
await check('1.4-4', 'logout and per-device sign-out revoke tokens on the server', async () => {
  await signIn(manager);
  const copy = new Client();
  copy.jar = { ...manager.client.jar };
  await manager.client.req('POST', 'auth/logout', {});
  assert.equal((await copy.req('GET', 'account')).status, 401);
  const first = await signIn(manager);
  await signIn(manager);
  const list = await ok(manager, 'GET', 'account');
  for (const s of list.sessions.filter((s) => s.id !== list.currentSession))
    assert.ok((await manager.client.req('DELETE', `account/sessions/${s.id}`)).status < 300);
  assert.equal((await first.req('GET', 'account')).status, 401);
});
await check('1.4-5', '15 minute idle timeout and 8 hour absolute limit are enforced', async () => {
  await signIn(manager);
  expire(manager.client, `"lastSeenAt"=(now() at time zone 'utc')-interval '16 minutes'`);
  const idle = await manager.client.req('GET', 'account');
  assert.equal(idle.body.code, 'IDLE');
  await signIn(manager);
  const hours = Number(sql(`SELECT extract(epoch FROM ("expiresAt"-"createdAt"))/3600 FROM "Session" ORDER BY "createdAt" DESC LIMIT 1`));
  assert.ok(Math.abs(hours - 8) < 0.01, `absolute lifetime ${hours}h`);
  expire(manager.client, `"expiresAt"=(now() at time zone 'utc')-interval '1 second'`);
  assert.equal((await manager.client.req('GET', 'account')).status, 401);
});

// ---------------- MFA recovery
await check('1.5-3', 'lost authenticator: password plus emailed link resets MFA and re-enrols', async () => {
  clearLimits();
  const anon = new Client();
  await anon.req('POST', 'auth/mfa/recover', { username: meron.name, password: meron.password });
  const token = await tokenFor(meron.email, 'mfa-reset');
  assert.equal((await anon.req('POST', 'auth/mfa/reset', { token })).status, 201);
  const r = await new Client().req('POST', 'auth/login', { username: meron.name, password: meron.password });
  assert.equal(r.body.next, 'enroll');
  await signIn(meron);
});

// ---------------- logging, integrity, monitoring
await check('2.1-1', 'entries carry username, timestamp, IP address and action', async () => {
  const { rows } = await ok(auditor, 'GET', 'logs?category=auth');
  const login = rows.find((r) => r.action === 'login');
  assert.ok(login.username && login.at && login.ip && login.action);
});
await check('2.1-2', 'authentication successes and failures, access decisions and data changes are logged', async () => {
  logged('login'); logged('login', 'failed'); logged('authorization'); logged('authorization', 'denied'); logged('part.created');
});
await check('2.1-3', 'sensitive reads and administrative actions are logged', async () => {
  for (const a of ['part.file.read', 'report.exported', 'user.unlocked', 'access.confirmed']) logged(a);
});
await check('2.3-1', 'log detail is encrypted in the database', async () => {
  const rows = sql(`SELECT detail FROM "AuditLog" WHERE action='role.requested'`).split('\n');
  assert.ok(rows.every((d) => /^[A-Za-z0-9+/=]+$/.test(d) && !d.includes('night shift')));
  const { rows: plain } = await ok(auditor, 'GET', 'logs?category=admin');
  assert.ok(plain.some((r) => r.detail.includes('night shift')), 'auditor cannot read detail');
});
await check('2.3-2', 'neither the application account nor a plain superuser can edit or delete log rows', async () => {
  for (const stmt of [`UPDATE "AuditLog" SET result='ok'`, `DELETE FROM "AuditLog"`, `UPDATE "StockEntry" SET delta=0`, `DELETE FROM "StockEntry"`]) {
    const out = dc(['exec', '-T', 'db', 'psql', '-U', 'gp_app', '-d', 'guardedparts', '-c', stmt], { allowFail: true });
    assert.match(out, /permission denied/, stmt);
  }
  assert.match(dc([...psql, `DELETE FROM "AuditLog"`], { allowFail: true }), /append-only/);
});
await check(['2.3-2', '2.5-1'], 'tampering that bypasses the triggers is detected in the log and the stock ledger', async () => {
  assert.equal((await ok(auditor, 'GET', 'logs/verify')).intact, true);
  const row = sql(`SELECT id FROM "AuditLog" WHERE action='account.locked' LIMIT 1`);
  const forge = (v) => sql(`ALTER TABLE "AuditLog" DISABLE TRIGGER USER; UPDATE "AuditLog" SET username='${v}' WHERE id=${row}; ALTER TABLE "AuditLog" ENABLE TRIGGER USER`);
  forge('someone.else');
  const bad = await ok(auditor, 'GET', 'logs/verify');
  assert.equal(bad.intact, false);
  assert.equal(String(bad.brokenAt), row);
  forge(meron.name);
  assert.equal((await ok(auditor, 'GET', 'logs/verify')).intact, true);
  const entry = sql(`SELECT max(id) FROM "StockEntry" WHERE "partId"=${partId}`);
  const note = (v) => sql(`ALTER TABLE "StockEntry" DISABLE TRIGGER USER; UPDATE "StockEntry" SET note='${v}' WHERE id=${entry}; ALTER TABLE "StockEntry" ENABLE TRIGGER USER`);
  const original = sql(`SELECT note FROM "StockEntry" WHERE id=${entry}`);
  note('forged');
  assert.equal((await ok(manager, 'GET', `parts/${partId}`)).entries[0].verified, false);
  note(original);
  assert.equal((await ok(manager, 'GET', `parts/${partId}`)).entries[0].verified, true);
  alerted('log-tampering');
  alerted('ledger-tampering');
});
await check(['2.3-2', '2.5-1'], 'a stock figure changed outside the ledger is reported', async () => {
  const stock = sql(`SELECT stock FROM "Part" WHERE id=${partId}`);
  sql(`UPDATE "Part" SET stock=stock+7 WHERE id=${partId}`);
  await ok(manager, 'GET', `parts/${partId}`);
  sql(`UPDATE "Part" SET stock=${stock} WHERE id=${partId}`);
  assert.ok(Number(sql(`SELECT count(*) FROM "Alert" WHERE message LIKE '%does not match its ledger%'`)) > 0);
});
await check('2.4-1', 'both application instances and the worker write to one central log', async () => {
  const { rows } = await ok(auditor, 'GET', 'logs?category=system');
  assert.ok(new Set(rows.filter((r) => r.action === 'startup').map((r) => r.detail)).size >= 2);
  logged('worker.startup');
});
await check('2.4-3', 'security dashboard reports daily failures, denials and changes', async () => {
  const t = await ok(auditor, 'GET', 'security/trends');
  assert.ok(t.rows.at(-1).failed > 0 && t.rows.at(-1).denied > 0 && t.rows.at(-1).changes > 0);
});
await check('2.5-1', 'repeated denied requests raise an unusual-access alert', async () => {
  await signIn(tech);
  for (let i = 0; i < 6; i++) await tech.client.req('GET', 'users');
  alerted('unusual-access');
});
await check('2.5-2', 'alerts are mailed to the auditor, escalated to administrators if ignored, and acknowledged', async () => {
  assert.ok((await mails(auditor.email)).some((m) => /GuardedParts alert/.test(m.subject)));
  sql(`UPDATE "Alert" SET at=(now() at time zone 'utc')-interval '40 minutes' WHERE id=(SELECT min(id) FROM "Alert")`);
  await waitFor('escalation mail', async () => (await mails(admin.email)).some((m) => m.subject.startsWith('ESCALATION')), 100);
  const open = (await ok(auditor, 'GET', 'alerts')).find((a) => !a.acknowledgedAt);
  await ok(auditor, 'POST', `alerts/${open.id}/acknowledge`, {});
  assert.equal(sql(`SELECT "acknowledgedBy" FROM "Alert" WHERE id=${open.id}`), auditor.name);
});

// ---------------- data protection and service-to-service security
await check(['4.4-1', '3-2'], 'every application and worker database connection uses TLS', async () => {
  const q = `SELECT count(*) FILTER (WHERE s.ssl), count(*) FILTER (WHERE NOT s.ssl) FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid) WHERE usename IN ('gp_app','gp_worker')`;
  const [secure, clear] = sql(q).split('|').map(Number);
  assert.ok(secure > 0 && clear === 0, `${secure} TLS, ${clear} clear`);
});
await check('4.5-3', 'API and database refuse clients without a certificate (mutual TLS)', async () => {
  const curl = (extra) => dc(['exec', '-T', 'web', 'sh', '-c', `curl -sS --cacert /certs/ca.crt ${extra} https://api:3000/api/health`], { allowFail: true });
  assert.match(curl(''), /^FAILED/);
  assert.match(curl('--cert /certs/proxy.crt --key /certs/proxy.key'), /"status":"ok"/);
  const noCert = dc(['exec', '-T', 'worker', 'sh', '-c', 'PGSSLCERT=/nonexistent PGSSLMODE=require psql -h db -U gp_worker -d guardedparts -c "select 1"'], { allowFail: true });
  assert.match(noCert, /certificate/);
});
await check('4.4-3', 'masking script removes personal data from a copy used outside production', async () => {
  dc(['exec', '-T', 'db', 'sh', '-c', 'dropdb -U postgres --if-exists masktest && createdb -U postgres masktest && pg_dump -U postgres guardedparts | psql -q -U postgres -d masktest >/dev/null']);
  dc(['exec', '-T', 'db', 'psql', '-q', '-U', 'postgres', '-d', 'masktest', '-v', 'ON_ERROR_STOP=1'], { input: fs.readFileSync('deploy/mask.sql', 'utf8') });
  const dump = dc(['exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', 'masktest', '-tAc', 'SELECT username,email,"fullName","passwordHash" FROM "User"']);
  assert.doesNotMatch(dump, /meron|samuel|guardedparts\.local|argon2/i);
  dc(['exec', '-T', 'db', 'dropdb', '-U', 'postgres', 'masktest']);
});
await check('4.4-4', 'disabled account can be securely erased while history stays attributable', async () => {
  const uid = id(meron);
  await refused(admin, 'POST', `users/${uid}/erase`, {}, 409);
  await ok(admin, 'POST', `users/${uid}/active`, { active: false });
  await ok(admin, 'POST', `users/${uid}/erase`, {});
  assert.equal(sql(`SELECT "fullName"||'|'||email FROM "User" WHERE id=${uid}`), `Erased user|erased-${uid}@invalid`);
  clearLimits();
  assert.equal((await new Client().req('POST', 'auth/login', { username: `erased-${uid}`, password: 'anything-at-all' })).status, 401);
});
await check('1.3-4', 'no password appears in any service log', async () => {
  const logs = dc(['logs', 'web', 'api', 'worker', 'db']);
  for (const p of [seed, ...Object.values(pw)]) assert.ok(!logs.includes(p), 'password found in logs');
});

// ---------------- backups
const backupJob = async (type) => {
  await ok(admin, 'POST', 'backups', { type });
  const jid = sql(`SELECT max(id) FROM "BackupRun"`);
  const row = await waitFor(`${type} job`, async () => {
    const [status, offsite, message, file] = sql(`SELECT status,offsite,message,coalesce(file,'') FROM "BackupRun" WHERE id=${jid}`).split('|');
    return ['ok', 'failed'].includes(status) && { status, offsite, message, file };
  }, 120);
  assert.equal(row.status, 'ok', row.message);
  return row;
};
let full;
await check('3-1', 'full and incremental backups run on a schedule and on demand', async () => {
  assert.ok(Number(sql(`SELECT count(*) FROM "BackupRun" WHERE "requestedBy"='schedule' AND type='full' AND status='ok'`)) > 0, 'no scheduled backup');
  assert.equal((await upload(png, 'sheet.png', 'image/png')).status, 201);
  full = await backupJob('full');
  await ok(keeper, 'POST', `parts/${partId}/movements`, { kind: 'RECEIVE', quantity: 1, note: 'After full', reference: '' }).catch(async () => { await signIn(keeper); });
  await backupJob('incremental');
});
await check('3-2', 'backup files are encrypted before storage and transfer', async () => {
  const head = dc(['exec', '-T', 'worker', 'node', '-e', `process.stdout.write(require('fs').readFileSync('/backups/${full.file}').subarray(0,4096).toString('latin1'))`]);
  assert.ok(!head.startsWith('\x1f\x8b') && !head.includes('PG_VERSION'), 'backup readable');
});
await check('3-3', 'local plus offsite copy on different storage; the offsite version cannot be deleted', async () => {
  assert.equal(full.offsite, 't');
  const script = `
    const {S3Client,ListObjectVersionsCommand,DeleteObjectCommand,HeadObjectCommand}=require('@aws-sdk/client-s3');
    const s=new S3Client({endpoint:process.env.OFFSITE_ENDPOINT,region:'us-east-1',forcePathStyle:true,credentials:{accessKeyId:process.env.OFFSITE_KEY,secretAccessKey:process.env.OFFSITE_SECRET}});
    const B='guardedparts-offsite', K='${full.file}';
    (async()=>{
      const v=(await s.send(new ListObjectVersionsCommand({Bucket:B,Prefix:K}))).Versions.find(x=>x.Key===K);
      let deleted=true;
      try{await s.send(new DeleteObjectCommand({Bucket:B,Key:K,VersionId:v.VersionId,BypassGovernanceRetention:true}))}catch(e){deleted=false}
      const h=await s.send(new HeadObjectCommand({Bucket:B,Key:K,VersionId:v.VersionId}));
      console.log(JSON.stringify({deleted,mode:h.ObjectLockMode}))
    })()`;
  const out = JSON.parse(dc(['exec', '-T', 'worker', 'node', '-e', script]));
  assert.deepEqual(out, { deleted: false, mode: 'COMPLIANCE' });
});
await check('3-4', 'only administrators manage backups; the web application cannot reach backup storage', async () => {
  for (const u of [manager, auditor, keeper]) await refused(u, 'GET', 'backups');
  assert.match(dc(['exec', '-T', 'api', 'ls', '/backups'], { allowFail: true }), /^FAILED/);
  assert.match(dc(['exec', '-T', 'api', 'node', '-e', "fetch('http://offsite:9000').then(()=>console.log('reached'))"], { allowFail: true }), /^FAILED/);
});
await check(['3-5', '6.2-2'], 'restore test rebuilds a database from the offsite copy and queries it', async () => {
  const r = await backupJob('restore-test');
  assert.match(r.message, /Restored \d+ backup\(s\): \d+ parts.*[1-9]\d* uploaded file/);
});
await check('3-6', 'backup and restore operations are in the audit log', async () => {
  for (const a of ['backup.requested.full', 'backup.full', 'backup.incremental', 'restore.test']) logged(a);
});

await check(['2.3-2', '2.5-1'], 'entries deleted from the end of the log are exposed by the offsite record', async () => {
  await backupJob('incremental');
  const from = sql(`SELECT max(id) FROM "AuditLog" WHERE action='backup.requested.incremental'`);
  sql(`ALTER TABLE "AuditLog" DISABLE TRIGGER USER; DELETE FROM "AuditLog" WHERE id >= ${from}; ALTER TABLE "AuditLog" ENABLE TRIGGER USER`);
  await backupJob('incremental');
  assert.ok(Number(sql(`SELECT count(*) FROM "Alert" WHERE message LIKE 'Audit entry %recorded offsite%'`)) > 0, 'deletion not reported');
});

// ---------------- awareness
await check('6.3-2', 'simulated phishing campaign sends practice mail and records who clicked', async () => {
  const { sent } = await ok(auditor, 'POST', 'awareness/campaign', {});
  assert.ok(sent >= 4);
  const token = await tokenFor(tech.email, 'caught');
  await new Client().req('POST', 'auth/phish-click', { token });
  assert.equal((await ok(auditor, 'GET', 'awareness')).clicked, 1);
  logged('awareness.phish-clicked');
});

// ---------------- configuration changes, redundancy, retention (restarts containers)
await check('6.2-3', 'the service keeps answering while one application instance is down', async () => {
  await sleep(12_000); // both instances must be in the proxy's list, which it refreshes every 10 s
  const one = `${PROJECT}-api-1`;
  execFileSync('docker', ['stop', one], { stdio: 'ignore' });
  try {
    for (let i = 0; i < 12; i++) assert.equal((await fetch(`${BASE}/api/health`)).status, 200, `request ${i} failed`);
  } finally {
    execFileSync('docker', ['start', one], { stdio: 'ignore' });
  }
  await healthy();
  logged('shutdown');
});
await check('1.2-3', 'with a reCAPTCHA secret set, a forged token is refused', async () => {
  const attempt = async (env2) => {
    dc(['up', '-d', '--force-recreate', '--no-deps', 'api'], { env: env2 });
    await sleep(4000);
    await healthy();
    clearLimits();
    return register({ username: 'bot.account', email: 'bot@example.com', password: pw.first, captcha: 'forged' });
  };
  const forged = await attempt({ RECAPTCHA_SECRET: 'invalid-test-secret' });
  assert.equal(forged.status, 400, forged.text);
  assert.match(forged.body.message, /automated-use/);
});
await check(['2.2-1', '2.5-1'], 'startup, shutdown, configuration change, service failure and security alerts are logged', async () => {
  for (const a of ['startup', 'shutdown', 'security.alert']) logged(a);
  logged('service.failure', 'failed');
  alerted('configuration-change');
});
dc(['up', '-d', '--force-recreate', '--no-deps', 'api']);
await healthy();

const worker = (env2) => dc(['up', '-d', '--force-recreate', '--no-deps', 'worker'], { env: env2 });
await check('3-7', 'expired backups are overwritten, removed and the disposal is logged', async () => {
  worker({ BACKUP_KEEP_DAYS: '0' });
  await waitFor('disposal', async () => Number(sql(`SELECT count(*) FROM "BackupRun" WHERE status='disposed'`)) > 0, 60);
  const gone = sql(`SELECT file FROM "BackupRun" WHERE status='disposed' LIMIT 1`);
  assert.match(dc(['exec', '-T', 'worker', 'ls', `/backups/${gone}`], { allowFail: true }), /^FAILED/);
  logged('backup.disposed');
});
await check('2.4-2', 'logs past the retention period are purged and the remaining chain still verifies', async () => {
  const before = Number(sql(`SELECT count(*) FROM "AuditLog"`));
  worker({ LOG_RETENTION_DAYS: '0' });
  await waitFor('retention run', async () => sql(`SELECT count(*) FROM "ChainAnchor"`) === '1', 60);
  logged('logs.retention');
  assert.ok(Number(sql(`SELECT count(*) FROM "AuditLog"`)) < before);
  await signIn(auditor);
  assert.equal((await ok(auditor, 'GET', 'logs/verify')).intact, true);
});
dc(['up', '-d', '--force-recreate', '--no-deps', 'worker']);

fs.mkdirSync('docs/test-results', { recursive: true });
fs.writeFileSync('docs/test-results/e2e.json', JSON.stringify({ ranAt: new Date().toISOString(), target: PROJECT, results }, null, 1));
const failed = results.filter((r) => !r.ok).length;
console.log(`\n${results.length - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
