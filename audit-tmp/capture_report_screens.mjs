import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { BASE, ROOT, SEED, clearLimits, nextCode } from './lib.mjs';

const require = createRequire(import.meta.url);
const { chromium } = require('../tests/node_modules/playwright-core');

const OUT_DIR = path.join(ROOT, 'audit-tmp', 'screenshots');
fs.mkdirSync(OUT_DIR, { recursive: true });

const spki = new crypto.X509Certificate(fs.readFileSync(path.join(ROOT, 'certs', 'web.crt'))).publicKey.export({ type: 'spki', format: 'der' });
const pin = crypto.createHash('sha256').update(spki).digest('base64');
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-rep-shots2-'));
const context = await chromium.launchPersistentContext(profile, {
  channel: 'chrome',
  headless: true,
  viewport: { width: 1360, height: 860 },
  args: [`--ignore-certificate-errors-spki-list=${pin}`],
});
const page = context.pages()[0] ?? (await context.newPage());
page.setDefaultTimeout(30_000);

async function shot(name) {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.evaluate(() => document.fonts?.ready).catch(() => {});
  await page.waitForTimeout(700);
  const dest = path.join(OUT_DIR, `${name}.png`);
  await page.screenshot({ path: dest, fullPage: false });
  console.log('Saved:', dest);
}

async function uiSignIn(username) {
  await page.goto(BASE);
  await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(SEED);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('heading', { name: 'Enter your code', exact: true }).waitFor();
  const { code } = await nextCode(username);
  await page.getByLabel('Code', { exact: true }).fill(code);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByRole('navigation', { name: 'Main' }).waitFor();
}

async function uiSignOut() {
  await page.locator('#sidebar').getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
}

clearLimits();

// Auditor Audit log verify + Users screens (sara.auditor)
await uiSignIn('sara.auditor');
await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Audit log' }).click();
await page.getByRole('button', { name: /Check integrity/i }).click();
await page.getByText(/entries are intact/i).waitFor();
await shot('rep-07-auditor-logs');
await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Users' }).click();
await page.getByText('rahel.auditor').waitFor();
await shot('rep-10-users-roles');
await uiSignOut();

// Admin Backups screen (abel.admin)
await uiSignIn('abel.admin');
await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Backups' }).click();
await page.getByRole('heading', { name: 'Backups', exact: true }).waitFor();
await shot('rep-09-admin-backups');
await uiSignOut();

for (const [srcName, destName] of [
  ['final-login-page.png', 'rep-01-signin.png'],
  ['final-auditor-dashboard.png', 'rep-08-auditor-alerts.png'],
  ['final-mailpit-inbox.png', 'rep-11-mailpit.png'],
  ['final-grafana-dashboard.png', 'rep-12-grafana.png'],
]) {
  fs.copyFileSync(path.join(OUT_DIR, srcName), path.join(OUT_DIR, destName));
}

await context.close();
fs.rmSync(profile, { recursive: true, force: true });
console.log('Remaining report screenshots ready.');
