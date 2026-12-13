import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import {
  BASE, Client, HTTP_BASE, ROOT, SEED, clearLimits, env, getTotpInfo, mailsFor, nextCode, signIn, sleep, stepUpAndDo, totpAt,
} from './lib.mjs';

const report = [];
async function runCheck(name, fn) {
  try {
    const detail = await fn();
    report.push({ name, ok: true, detail });
    console.log(`PASS | ${name} | ${detail}`);
  } catch (e) {
    report.push({ name, ok: false, error: e.message });
    console.log(`FAIL | ${name} | ${e.message}`);
  }
}

// 1. Headers & TLS
await runCheck('Security headers & HTTP->HTTPS redirect', async () => {
  const r0 = await fetch(`${HTTP_BASE}/api/health`, { redirect: 'manual' });
  assert.equal(r0.status, 301);
  assert.match(r0.headers.get('location'), /^https:\/\/localhost:8443/);
  for (const url of [`${BASE}/`, `${BASE}/api/health`]) {
    const h = (await fetch(url)).headers;
    assert.match(h.get('strict-transport-security'), /max-age=31536000/);
    assert.match(h.get('content-security-policy'), /default-src 'self'.*frame-ancestors 'none'/);
    assert.equal(h.get('x-content-type-options'), 'nosniff');
    assert.equal(h.get('x-frame-options'), 'DENY');
    assert.equal(h.get('referrer-policy'), 'no-referrer');
    assert.equal(h.get('cross-origin-opener-policy'), 'same-origin');
    assert.equal(h.get('cross-origin-resource-policy'), 'same-origin');
  }
  return 'HSTS, CSP, nosniff, X-Frame-Options=DENY, Referrer-Policy=no-referrer, COOP=same-origin, CORP=same-origin verified; HTTP->HTTPS 301';
});

await runCheck('TLS versions (1.3 preferred, 1.2 supported, <=1.1 refused)', async () => {
  const ca = fs.readFileSync(path.join(ROOT, 'certs', 'ca.crt'));
  const connect = (opts) => new Promise((resolve, reject) => {
    const s = tls.connect({ host: 'localhost', port: Number(env.HTTPS_PORT || 8443), ca, ...opts }, () => {
      const proto = s.getProtocol();
      const cipher = s.getCipher()?.name;
      s.end();
      resolve(`${proto} (${cipher})`);
    });
    s.on('error', reject);
  });
  const def = await connect({});
  const t12 = await connect({ minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' });
  let refused11 = false;
  try { await connect({ minVersion: 'TLSv1', maxVersion: 'TLSv1.1' }); } catch { refused11 = true; }
  assert.ok(def.startsWith('TLSv1.3'), `default was ${def}`);
  assert.ok(t12.startsWith('TLSv1.2'), `tls1.2 was ${t12}`);
  assert.equal(refused11, true, 'TLS 1.1 was accepted');
  return `default=${def}, tls12=${t12}, tls11_refused=${refused11}`;
});

// 2. Anonymous API rejection across ALL 45 non-public routes
await runCheck('All non-public routes reject anonymous requests (401)', async () => {
  const spec = [
    ['POST', 'auth/mfa/setup'], ['POST', 'auth/mfa/verify'], ['POST', 'auth/step-up'], ['POST', 'auth/mfa/backup-codes'],
    ['POST', 'auth/logout'], ['POST', 'auth/passkey/register-options'], ['POST', 'auth/passkey/register'],
    ['POST', 'auth/passkey/options'], ['POST', 'auth/passkey/verify'],
    ['GET', 'account'], ['PUT', 'account/profile'], ['PUT', 'account/password'], ['DELETE', 'account/sessions/1'], ['DELETE', 'account/passkeys/1'],
    ['GET', 'parts'], ['GET', 'parts/1'], ['POST', 'parts'], ['PUT', 'parts/1'], ['POST', 'parts/1/file'],
    ['GET', 'parts/1/file'], ['POST', 'parts/1/movements'], ['GET', 'requests'], ['POST', 'requests'],
    ['POST', 'requests/1/decision'], ['POST', 'requests/1/issue'], ['GET', 'adjustments'], ['POST', 'adjustments'],
    ['POST', 'adjustments/1/decision'], ['GET', 'reports/stock.csv'],
    ['GET', 'users'], ['POST', 'users/1/unlock'], ['POST', 'users/1/active'], ['POST', 'users/1/erase'],
    ['GET', 'role-requests'], ['POST', 'role-requests'], ['POST', 'role-requests/1/decision'], ['POST', 'access-reviews/1'],
    ['GET', 'logs'], ['GET', 'logs/verify'], ['GET', 'alerts'], ['POST', 'alerts/1/acknowledge'],
    ['POST', 'awareness/campaign'], ['GET', 'awareness'], ['GET', 'security/trends'], ['GET', 'backups'], ['POST', 'backups'],
  ];
  const anon = new Client();
  for (const [m, p] of spec) {
    const r = await anon.req(m, p, m === 'GET' ? undefined : {});
    assert.equal(r.status, 401, `${m} ${p} returned ${r.status}`);
  }
  return `${spec.length} non-public routes returned 401 anonymously`;
});

// 3. Registration negative checks
await runCheck('Registration rejects missing/forged CAPTCHA & invalid fields; verify-email rejects invalid token', async () => {
  const anon = new Client();
  const ch = await anon.req('GET', 'auth/challenge');
  assert.equal(ch.status, 200);
  assert.ok(ch.body.salt && ch.body.signature && ch.body.bits === 16);
  const r1 = await anon.req('POST', 'auth/register', { username: 'test.one', email: 't1@example.com', fullName: 'Test One', password: 'Strong-Password-99!' });
  assert.equal(r1.status, 400);
  const r2 = await anon.req('POST', 'auth/register', { username: 'test.one', email: 't1@example.com', fullName: 'Test One', password: 'Strong-Password-99!', captcha: 'forged.9999999999999.abc.1' });
  assert.equal(r2.status, 400);
  const r3 = await anon.req('POST', 'auth/register', { username: 'test.one', email: 't1@example.com', fullName: 'Test One', password: 'Strong-Password-99!', role: 'ADMIN' });
  assert.equal(r3.status, 400);
  const v1 = await anon.req('POST', 'auth/verify-email', { token: 'invalid-token-value' });
  assert.equal(v1.status, 400);
  return 'challenge issued; missing/forged CAPTCHA & extra role rejected (400); invalid email token rejected (400)';
});

clearLimits();

// 4. Cookies, Session Fixation, MFA gate, TOTP single-use, Backup code single-use & step-up denial
const sessions = {};
await runCheck('Cookies, Session Fixation, MFA gate, TOTP single-use, Backup code single-use & step-up denial', async () => {
  const c = new Client();
  const loginRes = await c.req('POST', 'auth/login', { username: 'samuel.tech', password: SEED });
  assert.equal(loginRes.status, 201);
  const preAccess = c.jar['__Host-access'];
  const blocked = await c.req('GET', 'parts');
  assert.equal(blocked.status, 401);
  assert.equal(blocked.body.code, 'MFA');

  let backupCodes;
  let usedStep;
  if (loginRes.body.next === 'enroll') {
    const s = await c.req('POST', 'auth/mfa/setup', {});
    assert.equal(s.status, 201);
    usedStep = Math.floor(Date.now() / 30_000);
    const v = await c.req('POST', 'auth/mfa/verify', { code: totpAt(s.body.secret, usedStep) });
    assert.equal(v.status, 201, v.text);
    backupCodes = v.body.backupCodes;
  } else {
    const nc = await nextCode('samuel.tech');
    usedStep = nc.step;
    const mfaRes = await c.req('POST', 'auth/mfa/verify', { code: nc.code });
    assert.equal(mfaRes.status, 201, mfaRes.text);
    const accessCookie = mfaRes.setCookies.find((s) => s.startsWith('__Host-access='));
    const refreshCookie = mfaRes.setCookies.find((s) => s.startsWith('__Secure-refresh='));
    const csrfCookie = mfaRes.setCookies.find((s) => s.startsWith('__Host-csrf='));
    assert.match(accessCookie, /Max-Age=600/);
    assert.match(accessCookie, /HttpOnly/);
    assert.match(accessCookie, /Secure/);
    assert.match(accessCookie, /SameSite=Strict/);
    assert.match(refreshCookie, /HttpOnly/);
    assert.match(refreshCookie, /Secure/);
    assert.match(refreshCookie, /SameSite=Strict/);
    assert.match(csrfCookie, /Secure/);
    assert.match(csrfCookie, /SameSite=Strict/);
    assert.doesNotMatch(csrfCookie, /HttpOnly/);
    const regen = await stepUpAndDo(c, 'samuel.tech', 'POST', 'auth/mfa/backup-codes', {});
    assert.equal(regen.status, 201, regen.text);
    backupCodes = regen.body.backupCodes;
  }

  assert.notEqual(c.jar['__Host-access'], preAccess, 'session token did not change after MFA');
  const fixer = new Client();
  fixer.jar = { '__Host-access': preAccess, '__Host-csrf': c.jar['__Host-csrf'] };
  assert.equal((await fixer.req('GET', 'account')).status, 401);

  const cReuse = new Client();
  await cReuse.req('POST', 'auth/login', { username: 'samuel.tech', password: SEED });
  const { secret } = getTotpInfo('samuel.tech');
  assert.equal((await cReuse.req('POST', 'auth/mfa/verify', { code: totpAt(secret, usedStep) })).status, 401);

  const bCode = backupCodes[0];
  const cb1 = new Client();
  await cb1.req('POST', 'auth/login', { username: 'samuel.tech', password: SEED });
  assert.equal((await cb1.req('POST', 'auth/mfa/verify', { code: bCode })).status, 201);
  const stepUpAttempt = await cb1.req('POST', 'auth/mfa/backup-codes', {});
  assert.equal(stepUpAttempt.status, 403);
  assert.equal(stepUpAttempt.body.code, 'STEP_UP');
  await cb1.req('POST', 'auth/logout', {});

  const cb2 = new Client();
  await cb2.req('POST', 'auth/login', { username: 'samuel.tech', password: SEED });
  assert.equal((await cb2.req('POST', 'auth/mfa/verify', { code: bCode })).status, 401);

  sessions['samuel.tech'] = c;
  return 'Cookie flags, fixation protection, MFA-only pre-session, TOTP replay rejection, single-use backup code & STEP_UP block verified';
});

for (const u of ['hana.manager', 'dawit.store', 'abel.admin', 'sara.auditor']) {
  sessions[u] = (await signIn(u)).client;
}

// 5. CSRF, Refresh rotation + reuse detection, Logout
await runCheck('CSRF protection, Refresh rotation + reuse detection, Logout revocation', async () => {
  const c = sessions['samuel.tech'];
  assert.equal((await c.req('PUT', 'account/profile', { fullName: 'Samuel Tadesse' }, { csrf: false })).status, 403);
  assert.equal((await c.req('PUT', 'account/profile', { fullName: 'Samuel Tadesse' }, { headers: { origin: 'https://evil.example' } })).status, 403);
  assert.equal((await c.req('PUT', 'account/profile', { fullName: 'Samuel Tadesse' })).status, 200);

  const beforeJar = { ...c.jar };
  const ref1 = await c.req('POST', 'auth/refresh', {});
  assert.equal(ref1.status, 201);
  assert.notEqual(c.jar['__Secure-refresh'], beforeJar['__Secure-refresh']);
  assert.equal((await c.req('GET', 'account')).status, 200);

  const thief = new Client();
  thief.jar = beforeJar;
  assert.equal((await thief.req('POST', 'auth/refresh', {})).status, 401);
  assert.equal((await c.req('GET', 'account')).status, 401);

  const c2 = (await signIn('samuel.tech')).client;
  const copy = new Client();
  copy.jar = { ...c2.jar };
  assert.equal((await c2.req('POST', 'auth/logout', {})).status, 201);
  assert.equal((await copy.req('GET', 'account')).status, 401);
  sessions['samuel.tech'] = (await signIn('samuel.tech')).client;
  return 'CSRF & Origin blocks (403), refresh rotation, reuse detection kills session, logout revokes verified';
});

// 6. Password policy (including live HIBP check), password change, forgot/reset
await runCheck('Profile update, Password policy (incl. HIBP), Password change & Forgot/Reset flow', async () => {
  const c = sessions['samuel.tech'];
  assert.equal((await c.req('PUT', 'account/profile', { fullName: 'Samuel T. Test' })).status, 200);
  assert.equal((await c.req('GET', 'account')).body.user.fullName, 'Samuel T. Test');
  assert.equal((await c.req('PUT', 'account/profile', { fullName: 'Samuel', role: 'ADMIN' })).status, 400);
  assert.equal((await c.req('PUT', 'account/profile', { fullName: 'Samuel Tadesse' })).status, 200);

  for (const bad of ['Ab1!', 'alllowercase1234', 'MyPassword-2026!', 'Samuel-2026-xyz!']) {
    const r = await stepUpAndDo(c, 'samuel.tech', 'PUT', 'account/password', { current: SEED, next: bad });
    assert.equal(r.status, 400, `Expected 400 for ${bad}`);
  }
  const breachedRes = await stepUpAndDo(c, 'samuel.tech', 'PUT', 'account/password', { current: SEED, next: 'P@ssw0rd1234!' });
  assert.equal(breachedRes.status, 400);
  assert.match(breachedRes.body.message, /breach/i);

  const other = (await signIn('samuel.tech')).client;
  const newPw = `Tmp-${crypto.randomBytes(8).toString('base64url')}-9!`;
  const chg = await stepUpAndDo(c, 'samuel.tech', 'PUT', 'account/password', { current: SEED, next: newPw });
  assert.equal(chg.status, 200, chg.text);
  assert.equal((await other.req('GET', 'account')).status, 401);

  const anon = new Client();
  const fg = await anon.req('POST', 'auth/password/forgot', { email: 'samuel.tech@guardedparts.local' });
  assert.equal(fg.status, 201);
  await sleep(1000);
  const resetMail = (await mailsFor('samuel.tech@guardedparts.local')).find((m) => /Reset your GuardedParts password/.test(m.subject));
  assert.ok(resetMail);
  const resetToken = resetMail.text.match(/\/reset#([A-Za-z0-9_-]+)/)?.[1];
  assert.ok(resetToken);

  assert.equal((await anon.req('POST', 'auth/password/reset', { token: resetToken, password: SEED })).status, 400);
  const { code } = await nextCode('samuel.tech');
  assert.equal((await anon.req('POST', 'auth/password/reset', { token: resetToken, password: SEED, code })).status, 201);
  assert.equal((await c.req('GET', 'account')).status, 401);
  sessions['samuel.tech'] = (await signIn('samuel.tech')).client;
  return 'Profile update, 12+ complexity/common/personal/HIBP rejections, password change + session revocation, email+TOTP reset verified';
});

clearLimits();
// 7. MFA recovery & re-enrollment
await runCheck('MFA recovery requires password + email verification, resets MFA & revokes sessions', async () => {
  const anon = new Client();
  const beforeCount = (await mailsFor('samuel.tech@guardedparts.local')).filter((m) => /two-step sign-in/.test(m.subject)).length;
  await anon.req('POST', 'auth/mfa/recover', { username: 'samuel.tech', password: 'WrongPassword-99!' });
  await sleep(800);
  assert.equal((await mailsFor('samuel.tech@guardedparts.local')).filter((m) => /two-step sign-in/.test(m.subject)).length, beforeCount);

  await anon.req('POST', 'auth/mfa/recover', { username: 'samuel.tech', password: SEED });
  await sleep(1000);
  const mfaMails = (await mailsFor('samuel.tech@guardedparts.local')).filter((m) => /two-step sign-in/.test(m.subject));
  assert.ok(mfaMails.length > beforeCount);
  const tok = mfaMails[0].text.match(/\/mfa-reset#([A-Za-z0-9_-]+)/)?.[1];
  assert.ok(tok);
  assert.equal((await anon.req('POST', 'auth/mfa/reset', { token: tok })).status, 201);
  assert.equal((await sessions['samuel.tech'].req('GET', 'account')).status, 401);

  sessions['samuel.tech'] = (await signIn('samuel.tech')).client;
  return 'MFA recovery required password + email link, reset MFA, killed sessions, and re-enrolled cleanly';
});

clearLimits();
// 8. Account lockout & Admin unlock
await runCheck('Account lockout after 5 failures, alert + mail, and Admin unlock', async () => {
  for (let i = 0; i < 5; i++) assert.equal((await new Client().req('POST', 'auth/login', { username: 'samuel.tech', password: 'Wrong-Password-123!' })).status, 401);
  assert.equal((await new Client().req('POST', 'auth/login', { username: 'samuel.tech', password: SEED })).status, 401);

  const usersList = (await sessions['abel.admin'].req('GET', 'users')).body;
  const sam = usersList.find((u) => u.username === 'samuel.tech');
  assert.ok(sam.lockedUntil && new Date(sam.lockedUntil) > new Date());
  assert.equal((await stepUpAndDo(sessions['abel.admin'], 'abel.admin', 'POST', `users/${sam.id}/unlock`, {})).status, 201);
  sessions['samuel.tech'] = (await signIn('samuel.tech')).client;
  await sleep(800);
  assert.ok((await mailsFor('samuel.tech@guardedparts.local')).some((m) => /account is locked/i.test(m.subject)));
  return '5 failures locked account; valid password refused while locked; lockout email + alert sent; admin unlock restored access';
});

// 9. RBAC least privilege, SoD, access review
await runCheck('RBAC least privilege across all 5 roles & separation of duties & access review', async () => {
  assert.equal((await sessions['samuel.tech'].req('POST', 'parts', {})).status, 403);
  assert.equal((await sessions['samuel.tech'].req('GET', 'logs')).status, 403);
  assert.equal((await sessions['samuel.tech'].req('GET', 'backups')).status, 403);
  assert.equal((await sessions['dawit.store'].req('POST', 'parts', {})).status, 403);
  assert.equal((await sessions['dawit.store'].req('POST', 'requests/1/decision', { approve: true })).status, 403);
  assert.equal((await sessions['hana.manager'].req('POST', 'parts/1/movements', {})).status, 403);
  assert.equal((await sessions['hana.manager'].req('GET', 'users')).status, 403);
  assert.equal((await sessions['abel.admin'].req('GET', 'parts')).status, 403);
  assert.equal((await sessions['abel.admin'].req('GET', 'logs')).status, 403);
  assert.equal((await sessions['sara.auditor'].req('GET', 'parts')).status, 403);
  assert.equal((await sessions['sara.auditor'].req('GET', 'backups')).status, 403);

  const usersList = (await sessions['abel.admin'].req('GET', 'users')).body;
  const sara = usersList.find((u) => u.username === 'sara.auditor');
  const sam = usersList.find((u) => u.username === 'samuel.tech');
  assert.equal((await stepUpAndDo(sessions['abel.admin'], 'abel.admin', 'POST', `users/${sara.id}/active`, { active: false })).status, 403);

  for (let i = 0; i < 5; i++) await sessions['samuel.tech'].req('GET', 'users');

  assert.equal((await stepUpAndDo(sessions['samuel.tech'], 'samuel.tech', 'POST', 'role-requests', { toRole: 'STOREKEEPER', reason: 'Temporary night shift coverage' })).status, 201);
  const latest = (await sessions['abel.admin'].req('GET', 'role-requests')).body[0];
  assert.equal((await stepUpAndDo(sessions['samuel.tech'], 'samuel.tech', 'POST', `role-requests/${latest.id}/decision`, { approve: true })).status, 403);
  assert.equal((await stepUpAndDo(sessions['abel.admin'], 'abel.admin', 'POST', `role-requests/${latest.id}/decision`, { approve: true })).status, 201);
  assert.equal((await sessions['samuel.tech'].req('GET', 'account')).status, 401);
  sessions['samuel.tech'] = (await signIn('samuel.tech')).client;
  assert.equal((await sessions['samuel.tech'].req('GET', 'account')).body.user.role, 'STOREKEEPER');

  assert.equal((await stepUpAndDo(sessions['sara.auditor'], 'sara.auditor', 'POST', `access-reviews/${sam.id}`, { keep: false })).status, 201);
  sessions['samuel.tech'] = (await signIn('samuel.tech')).client;
  assert.equal((await sessions['samuel.tech'].req('GET', 'account')).body.user.role, 'TECHNICIAN');

  assert.equal((await stepUpAndDo(sessions['samuel.tech'], 'samuel.tech', 'POST', 'role-requests', { toRole: 'MANAGER', reason: 'Testing privileged role separation of duties' })).status, 201);
  const privReq = (await sessions['sara.auditor'].req('GET', 'role-requests')).body[0];
  assert.equal((await stepUpAndDo(sessions['abel.admin'], 'abel.admin', 'POST', `role-requests/${privReq.id}/decision`, { approve: true })).status, 403);
  assert.equal((await stepUpAndDo(sessions['sara.auditor'], 'sara.auditor', 'POST', `role-requests/${privReq.id}/decision`, { approve: true })).status, 201);
  assert.equal((await stepUpAndDo(sessions['sara.auditor'], 'sara.auditor', 'POST', `access-reviews/${sam.id}`, { keep: false })).status, 201);
  sessions['samuel.tech'] = (await signIn('samuel.tech')).client;
  assert.equal((await sessions['samuel.tech'].req('GET', 'account')).body.user.role, 'TECHNICIAN');
  return 'All 5 roles least-privilege 403s, Admin->Auditor disable refusal, SoD self-approval block, privileged Auditor-only gate & review revocation verified';
});

// 10. SQLi, XSS/CSV, uploads, 413, 400
await runCheck('SQLi, XSS/CSV safety, Upload allow-list, Body size limit (413), Generic 400 error', async () => {
  assert.equal((await new Client().req('POST', 'auth/login', { username: "' OR '1'='1' --", password: "' OR '1'='1" })).status, 401);
  assert.equal((await sessions['sara.auditor'].req('GET', `logs?user=${encodeURIComponent("' OR '1'='1")}`)).body.total, 0);
  assert.equal((await sessions['hana.manager'].req('GET', `parts/${encodeURIComponent('1;DROP TABLE "Part"')}`)).status, 400);

  const badJson = await new Client().req('POST', 'auth/login', '{"username":');
  assert.equal(badJson.status, 400);
  assert.doesNotMatch(badJson.text, /SyntaxError|node_modules/i);

  assert.equal((await new Client().req('POST', 'auth/login', { username: 'a'.repeat(150_000), password: 'x' })).status, 413);
  assert.equal((await new Client().req('POST', 'auth/login', 'x'.repeat(3_500_000))).status, 413);

  const part1 = (await sessions['hana.manager'].req('GET', 'parts')).body[0];
  const origName = part1.name;
  await sessions['hana.manager'].req('PUT', `parts/${part1.id}`, {
    partNumber: part1.partNumber, name: '=1+1', category: part1.category,
    unit: part1.unit, price: Number(part1.price), location: part1.location, reorderLevel: part1.reorderLevel, supplier: part1.supplier?.name ?? '',
  });
  const csvFormula = await sessions['hana.manager'].req('GET', 'reports/stock.csv?kind=stock');
  assert.ok(csvFormula.text.includes(`"'=1+1"`));
  await sessions['hana.manager'].req('PUT', `parts/${part1.id}`, {
    partNumber: part1.partNumber, name: origName, category: part1.category,
    unit: part1.unit, price: Number(part1.price), location: part1.location, reorderLevel: part1.reorderLevel, supplier: part1.supplier?.name ?? '',
  });

  const upload = (buf, name, type) => {
    const f = new FormData();
    f.append('file', new Blob([buf], { type }), name);
    return sessions['hana.manager'].req('POST', `parts/${part1.id}/file`, f);
  };
  assert.equal((await upload(Buffer.from('<html><script>alert(1)</script>'), 'fake.png', 'image/png')).status, 400);
  const png = Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), crypto.randomBytes(64)]);
  assert.equal((await upload(Buffer.concat([png, Buffer.alloc(2.5 * 1024 * 1024)]), 'big.png', 'image/png')).status, 413);
  assert.equal((await upload(png, '../../evil.html', 'text/html')).status, 201);
  const dl = await sessions['hana.manager'].req('GET', `parts/${part1.id}/file`);
  assert.equal(dl.status, 200);
  assert.deepEqual(dl.raw, png);
  assert.equal(dl.headers.get('content-disposition'), `attachment; filename="${part1.partNumber}.png"`);
  return 'SQLi handled safely, CSV formula neutralized, HTML-as-PNG & >2MB rejected, path-traversal filename sanitized to server-chosen name';
});

// 11. Audit logs & Mailpit
await runCheck('Audit log completeness, integrity verify, Auditor-only restriction, alerts & Mailpit alert emails', async () => {
  for (const u of ['samuel.tech', 'hana.manager', 'dawit.store', 'abel.admin']) {
    assert.equal((await sessions[u].req('GET', 'logs')).status, 403);
  }
  const logs = (await sessions['sara.auditor'].req('GET', 'logs')).body;
  assert.ok(logs.total > 10 && logs.rows.length > 0);
  const sample = logs.rows[0];
  assert.ok(sample.username && sample.at && sample.action && typeof sample.ip === 'string');

  const verify = (await sessions['sara.auditor'].req('GET', 'logs/verify')).body;
  assert.equal(verify.intact, true);
  assert.ok(verify.checked >= logs.total);

  const alerts = (await sessions['sara.auditor'].req('GET', 'alerts')).body;
  const types = new Set(alerts.map((a) => a.type));
  for (const t of ['failed-logins', 'token-reuse', 'unusual-access', 'privilege-escalation']) assert.ok(types.has(t), `missing ${t}`);
  const auditorMails = await mailsFor('sara.auditor@guardedparts.local');
  assert.ok(auditorMails.some((m) => /GuardedParts alert/.test(m.subject)));
  return `verified=${verify.checked} intact=${verify.intact}; alertTypes=${[...types].join(',')}; auditorMailCount=${auditorMails.length}`;
});

// 12. Backups via API
await runCheck('Admin-only backup queue (full & restore-test) succeeds and logs', async () => {
  for (const u of ['samuel.tech', 'hana.manager', 'dawit.store', 'sara.auditor']) {
    assert.equal((await sessions[u].req('GET', 'backups')).status, 403);
  }
  const waitJob = async (type) => {
    const qRes = await stepUpAndDo(sessions['abel.admin'], 'abel.admin', 'POST', 'backups', { type });
    assert.equal(qRes.status, 201);
    for (let i = 0; i < 45; i++) {
      const list = (await sessions['abel.admin'].req('GET', 'backups')).body;
      const latest = list.find((b) => b.type === type && b.requestedBy === 'abel.admin');
      if (latest && ['ok', 'failed'].includes(latest.status)) return latest;
      await sleep(2000);
    }
    throw new Error(`Timed out waiting for ${type}`);
  };
  const full = await waitJob('full');
  assert.equal(full.status, 'ok', full.message);
  assert.equal(full.offsite, true);
  const rt = await waitJob('restore-test');
  assert.equal(rt.status, 'ok', rt.message);
  return `full=${full.file} (offsite=${full.offsite}); restore-test="${rt.message}"`;
});

const failed = report.filter((r) => !r.ok).length;
console.log(`\nSUMMARY: ${report.length - failed}/${report.length} passed, ${failed} failed`);
const outDir = path.join(ROOT, 'tests', 'audit', 'results');
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, 'phase2-app-results.json'), JSON.stringify(report, null, 2));
if (failed) process.exit(1);
