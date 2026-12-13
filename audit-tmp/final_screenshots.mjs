import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { BASE, ROOT, SEED, clearLimits, env, nextCode } from './lib.mjs';

const require = createRequire(import.meta.url);
const { chromium } = require('../tests/node_modules/playwright-core');

const ARTIFACT_DIR = 'C:\\Users\\robel\\.gemini\\antigravity\\brain\\76faf7c0-4253-4ca3-9685-6d32b3e33cb0';
const OUT_DIR = path.join(ROOT, 'audit-tmp', 'screenshots');
fs.mkdirSync(OUT_DIR, { recursive: true });

const MAIL = `http://localhost:${env.MAIL_PORT || 8025}`;
const GRAFANA = `http://localhost:${env.GRAFANA_PORT || 3000}`;

const spki = new crypto.X509Certificate(fs.readFileSync(path.join(ROOT, 'certs', 'web.crt'))).publicKey.export({ type: 'spki', format: 'der' });
const pin = crypto.createHash('sha256').update(spki).digest('base64');
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-final-shots-'));
const context = await chromium.launchPersistentContext(profile, {
  channel: 'chrome',
  headless: true,
  viewport: { width: 1440, height: 900 },
  args: [`--ignore-certificate-errors-spki-list=${pin}`],
});
const page = context.pages()[0] ?? (await context.newPage());
page.setDefaultTimeout(30_000);

async function shot(name) {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.evaluate(() => document.fonts?.ready).catch(() => {});
  await page.waitForTimeout(800);
  const file = `${name}.png`;
  const p1 = path.join(OUT_DIR, file);
  const p2 = path.join(ARTIFACT_DIR, file);
  await page.screenshot({ path: p1, fullPage: true });
  fs.copyFileSync(p1, p2);
  console.log('Saved screenshot:', file);
}

clearLimits();

// 1. Login page
await page.goto(BASE);
await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
await shot('final-login-page');

// 2. Auditor dashboard (Sign in via TOTP and open Alerts & Audit)
await page.getByLabel('Username').fill('sara.auditor');
await page.getByLabel('Password').fill(SEED);
await page.getByRole('button', { name: 'Continue' }).click();
await page.getByRole('heading', { name: 'Enter your code', exact: true }).waitFor();
const { code } = await nextCode('sara.auditor');
await page.getByLabel('Code', { exact: true }).fill(code);
await page.getByRole('button', { name: 'Sign in', exact: true }).click();
await page.getByRole('navigation', { name: 'Main' }).waitFor();
const alertsLink = page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: /Alerts/i }).first();
if (await alertsLink.count()) {
  await alertsLink.click();
  await page.waitForTimeout(800);
}
await shot('final-auditor-dashboard');
await page.locator('#sidebar').getByRole('button', { name: 'Sign out', exact: true }).click();
await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();

// 3. Mailpit inbox
await page.goto(MAIL);
await page.waitForTimeout(1000);
await shot('final-mailpit-inbox');

// 4. Grafana Security Operations dashboard
await page.goto(`${GRAFANA}/login`);
await page.locator('input[name="user"]').fill(env.GRAFANA_ADMIN_USER || 'admin');
await page.locator('input[name="password"]').fill(env.GRAFANA_ADMIN_PASSWORD);
await page.getByRole('button', { name: 'Log in' }).click();
await page.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 20_000 });
await page.goto(`${GRAFANA}/d/gp-security-ops?orgId=1&from=now-24h&to=now`);
await page.getByText('Failed Logins (24h)').waitFor({ timeout: 20_000 });
await page.waitForTimeout(3000);
await shot('final-grafana-dashboard');

await context.close();
fs.rmSync(profile, { recursive: true, force: true });
