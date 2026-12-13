import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { BASE, ROOT, clearLimits, sql } from './lib.mjs';

const require = createRequire(import.meta.url);
const { chromium } = require('../tests/node_modules/playwright-core');

clearLimits();

// 1. Live challenge returns signed metadata + minSubmitMs >= 2000
const chRes = await fetch(`${BASE}/api/auth/challenge`);
assert.equal(chRes.status, 200);
const ch = await chRes.json();
assert.ok(ch.salt && ch.expires && ch.signature && typeof ch.bits === 'number');
assert.ok(ch.minSubmitMs >= 2000, `Expected minSubmitMs >= 2000, got ${ch.minSubmitMs}`);

// 2. Live register rejects empty captcha, forged captcha, and filled honeypot website
const baseBody = {
  username: 'bot.probe',
  email: 'bot.probe@example.com',
  fullName: 'Bot Probe',
  password: 'Tr7!vexed-Otter-lamp',
};
for (const bad of [
  { ...baseBody },
  { ...baseBody, captcha: 'forged.9999999999999.bad.0' },
  { ...baseBody, website: 'https://spam.example', captcha: `${ch.salt}.${ch.expires}.${ch.signature}.0` },
]) {
  const r = await fetch(`${BASE}/api/auth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(bad),
  });
  assert.equal(r.status, 400, `Expected 400 for bad registration payload, got ${r.status}`);
}
assert.ok(Number(sql(`SELECT count(*) FROM "AuditLog" WHERE action='register.honeypot' AND result='denied'`)) >= 1, 'Expected register.honeypot audit log');
clearLimits();

// 3. Browser UI check on /register: honest fallback notice + hidden honeypot input + zero CSP violations
const spki = new crypto.X509Certificate(fs.readFileSync(path.join(ROOT, 'certs', 'web.crt'))).publicKey.export({ type: 'spki', format: 'der' });
const pin = crypto.createHash('sha256').update(spki).digest('base64');
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-cap-'));
const context = await chromium.launchPersistentContext(profile, {
  channel: 'chrome',
  headless: true,
  viewport: { width: 1280, height: 800 },
  args: [`--ignore-certificate-errors-spki-list=${pin}`],
});
const page = context.pages()[0] ?? (await context.newPage());
page.setDefaultTimeout(30_000);
const pageErrors = [];
page.on('pageerror', (e) => pageErrors.push(e.message));
try {
  await page.goto(`${BASE}/register`);
  await page.getByRole('heading', { name: 'Create an account', exact: true }).waitFor();
  await page.getByText(/does not prove human presence/i).waitFor();
  const hp = page.locator('input[name="website"]');
  assert.equal(await hp.count(), 1);
  assert.equal(await hp.getAttribute('tabindex'), '-1');
  assert.equal(await hp.inputValue(), '');
  assert.equal(await page.locator('#root [style]').count(), 0);
  assert.deepEqual(pageErrors, []);
} finally {
  await context.close();
  fs.rmSync(profile, { recursive: true, force: true });
}

console.log('PASS | Stage 4.4: hardened challenge timing/honeypot rejections & UI human-presence disclosure verified');
