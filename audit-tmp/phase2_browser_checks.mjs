import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { BASE, MAIL, ROOT, SEED, clearLimits, nextCode } from './lib.mjs';

const require = createRequire(import.meta.url);
const { chromium } = require('../tests/node_modules/playwright-core');

clearLimits();

const spki = new crypto.X509Certificate(fs.readFileSync(path.join(ROOT, 'certs', 'web.crt'))).publicKey.export({ type: 'spki', format: 'der' });
const pin = crypto.createHash('sha256').update(spki).digest('base64');
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-xss-'));
const context = await chromium.launchPersistentContext(profile, {
  channel: 'chrome',
  headless: true,
  viewport: { width: 1280, height: 800 },
  args: [`--ignore-certificate-errors-spki-list=${pin}`],
});
const page = context.pages()[0] ?? (await context.newPage());
page.setDefaultTimeout(30_000);

let alertPopped = false;
page.on('dialog', async (d) => { alertPopped = true; await d.dismiss(); });

async function uiSignIn(username) {
  await page.goto(BASE);
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(SEED);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('heading', { name: 'Enter your code', exact: true }).waitFor();
  const { code } = await nextCode(username);
  await page.getByLabel('Code').fill(code);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('navigation', { name: 'Main' }).waitFor();
}

try {
  await uiSignIn('hana.manager');
  const storage = await page.evaluate(() => ({ local: { ...localStorage }, session: { ...sessionStorage } }));
  assert.deepEqual(storage.session, {});
  assert.equal(Object.keys(storage.local).filter((k) => k !== 'theme').length, 0);
  console.log('PASS | Browser storage clean (no auth/CSRF tokens in localStorage/sessionStorage):', JSON.stringify(storage));

  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Parts', exact: true }).click();
  await page.getByRole('heading', { name: 'Parts', exact: true }).waitFor();
  await page.getByRole('link', { name: 'Ball bearing 6204', exact: true }).click();
  await page.getByRole('heading', { name: 'Ball bearing 6204', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Edit details' }).click();
  await page.getByLabel('Name').fill('<img src=x onerror=alert(1)>');
  await page.getByRole('button', { name: 'Save changes' }).click();
  await page.getByText('Saved.').waitFor();
  await page.getByRole('button', { name: 'Close' }).click();

  try {
    await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Parts', exact: true }).click();
    await page.getByText('<img src=x onerror=alert(1)>').first().waitFor();
    assert.equal(alertPopped, false);
    assert.equal(await page.locator('main img').count(), 0);
    console.log('PASS | Browser XSS test: <img src=x onerror=alert(1)> rendered strictly as text; 0 dialogs, 0 img nodes');
  } finally {
    await page.getByRole('link', { name: '<img src=x onerror=alert(1)>', exact: true }).click();
    await page.getByRole('button', { name: 'Edit details' }).click();
    await page.getByLabel('Name').fill('Ball bearing 6204');
    await page.getByRole('button', { name: 'Save changes' }).click();
    await page.getByText('Saved.').waitFor();
    await page.getByRole('button', { name: 'Close' }).click();
  }

  await page.locator('#sidebar').getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();

  await uiSignIn('sara.auditor');
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Audit log', exact: true }).click();
  await page.getByRole('button', { name: 'Check integrity' }).click();
  const intactMsg = await page.getByText(/entries are intact/).textContent();
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Alerts', exact: true }).click();
  await page.getByRole('heading', { name: 'Last 14 days', exact: true }).waitFor();
  console.log('PASS | Auditor UI:', intactMsg);

  const msgs = await (await fetch(`${MAIL}/api/v1/messages?limit=50`)).json();
  console.log('Mailpit total messages:', msgs.total);
} finally {
  await context.close();
  fs.rmSync(profile, { recursive: true, force: true });
}
