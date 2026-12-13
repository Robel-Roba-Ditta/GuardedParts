import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';

const require = createRequire(import.meta.url);
const { chromium } = require('../tests/node_modules/playwright-core');
const { authenticator } = require('../backend/node_modules/otplib');

const ROOT = process.cwd();
const OUT_DIR = path.join(ROOT, 'audit-tmp', 'screenshots');
const ARTIFACT_DIR = 'C:\\Users\\robel\\.gemini\\antigravity\\brain\\76faf7c0-4253-4ca3-9685-6d32b3e33cb0';
fs.mkdirSync(OUT_DIR, { recursive: true });

const env = Object.fromEntries(
  fs.readFileSync(path.join(ROOT, '.env'), 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.includes('=') && !l.startsWith('#'))
    .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).trim()]),
);

const BASE = env.APP_ORIGIN || 'https://localhost:8443';
const MAIL = `http://localhost:${env.MAIL_PORT || 8025}`;
const PASSWORD = env.SEED_PASSWORD;

// 1. Verify self-signed cert triggers browser TLS error when untrusted
{
  const tmpProfile = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-certcheck-'));
  const ctx = await chromium.launchPersistentContext(tmpProfile, {
    channel: 'chrome',
    headless: true,
    viewport: { width: 1280, height: 800 },
  });
  const p = ctx.pages()[0] ?? (await ctx.newPage());
  let certErr = '';
  try {
    await p.goto(BASE, { timeout: 10000 });
  } catch (e) {
    certErr = String(e.message).split('\n')[0];
  }
  await ctx.close();
  fs.rmSync(tmpProfile, { recursive: true, force: true });
  console.log('Untrusted TLS check:', certErr);
}

// 2. Launch Chrome trusting exact SPKI of certs/web.crt (equivalent to accepting cert warning)
const spki = new crypto.X509Certificate(fs.readFileSync(path.join(ROOT, 'certs', 'web.crt'))).publicKey.export({ type: 'spki', format: 'der' });
const pin = crypto.createHash('sha256').update(spki).digest('base64');
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-audit-'));
const context = await chromium.launchPersistentContext(profile, {
  channel: 'chrome',
  headless: true,
  viewport: { width: 1280, height: 800 },
  args: [`--ignore-certificate-errors-spki-list=${pin}`],
});
const page = context.pages()[0] ?? (await context.newPage());
page.setDefaultTimeout(30_000);

const consoleIssues = [];
page.on('console', (m) => {
  if (m.type() === 'error' || /Content Security Policy|Refused to/i.test(m.text())) {
    consoleIssues.push(`${m.type()}: ${m.text()}`);
  }
});
page.on('pageerror', (e) => consoleIssues.push(`pageerror: ${e.message}`));

async function settle() {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.evaluate(() => document.fonts?.ready).catch(() => {});
  await page.waitForTimeout(400);
}

async function shot(name) {
  await settle();
  const file = `${name}.png`;
  const p1 = path.join(OUT_DIR, file);
  const p2 = path.join(ARTIFACT_DIR, file);
  await page.screenshot({ path: p1 });
  fs.copyFileSync(p1, p2);
  console.log('Saved screenshot:', file);
}

// Login page
await page.goto(BASE);
await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
await shot('phase1-login-page');

// Registration page (inspect only, do NOT submit/solve CAPTCHA)
await page.goto(`${BASE}/register`);
await page.getByRole('heading', { name: 'Create an account', exact: true }).waitFor();
const regInputs = await page.locator('form input').count();
const regSubmitDisabled = await page.getByRole('button', { name: 'Create account' }).isDisabled();
console.log(`Registration page: form inputs=${regInputs}, submitInitiallyDisabled=${regSubmitDisabled}`);
await shot('phase1-registration-page');

// Mailpit inbox
await page.goto(MAIL);
await page.waitForTimeout(800);
await shot('phase1-mailpit-inbox');

// Demo users enrollment & dashboard screenshots
const users = [
  ['samuel.tech', 'phase1-dashboard-technician'],
  ['hana.manager', 'phase1-dashboard-manager'],
  ['dawit.store', 'phase1-dashboard-storekeeper'],
  ['abel.admin', 'phase1-dashboard-admin'],
  ['sara.auditor', 'phase1-dashboard-auditor'],
];

const creds = {};
for (const [username, shotName] of users) {
  await page.goto(BASE);
  await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('heading', { name: 'Set up two-step sign-in', exact: true }).waitFor();

  if (username === 'samuel.tech') {
    await shot('phase1-mfa-setup');
  }
  const secretText = await page.getByText('Cannot scan?').textContent();
  const secret = secretText.split('key: ')[1].trim();
  const code = authenticator.generate(secret);
  await page.getByLabel('6-digit code').fill(code);
  await page.getByRole('button', { name: 'Turn on two-step sign-in' }).click();

  await page.getByRole('heading', { name: 'Save your backup codes', exact: true }).waitFor();
  const backupCodes = await page.locator('main ul li').allTextContents();
  assert.equal(backupCodes.length, 8, `Expected 8 backup codes for ${username}`);
  creds[username] = { secret, backupCodes };

  await page.getByRole('button', { name: 'I have saved them' }).click();
  await page.getByRole('navigation', { name: 'Main' }).waitFor();
  const navLinks = await page.getByRole('navigation', { name: 'Main' }).getByRole('link').allTextContents();
  console.log(`Logged in ${username}: nav=${JSON.stringify(navLinks)}`);
  await shot(shotName);

  await page.locator('#sidebar').getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
}

fs.writeFileSync(path.join(ROOT, 'audit-tmp', 'demo-totp.json'), JSON.stringify(creds, null, 2));
console.log('Console/CSP issues:', JSON.stringify(consoleIssues));

await context.close();
fs.rmSync(profile, { recursive: true, force: true });
