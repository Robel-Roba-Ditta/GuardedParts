import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';

const require = createRequire(import.meta.url);
const { chromium } = require('../tests/node_modules/playwright-core');

const ROOT = process.cwd();
const env = Object.fromEntries(
  fs.readFileSync(path.join(ROOT, '.env'), 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.includes('=') && !l.startsWith('#'))
    .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).trim()]),
);
const BASE = env.APP_ORIGIN || 'https://localhost:8443';
const MAIL = `http://localhost:${env.MAIL_PORT || 8025}`;
const SEED = env.SEED_PASSWORD;
const creds = JSON.parse(fs.readFileSync(path.join(ROOT, 'audit-tmp', 'demo-totp.json'), 'utf8'));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const base32 = (s) => Buffer.from([...s].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('').match(/.{8}/g).map((b) => parseInt(b, 2)));
const totpAt = (secret, step) => {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', base32(secret)).update(msg).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
};

const lastSteps = { 'hana.manager': Math.floor(Date.now() / 30_000) };
async function nextCode(username) {
  for (;;) {
    const now = Math.floor(Date.now() / 30_000);
    const step = Math.max((lastSteps[username] ?? 0) + 1, now);
    if (step <= now + 1) {
      lastSteps[username] = step;
      return totpAt(creds[username].secret, step);
    }
    await sleep(2000);
  }
}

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
  await page.getByLabel('Code').fill(await nextCode(username));
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('navigation', { name: 'Main' }).waitFor();
}

try {
  await uiSignIn('hana.manager');

  // Check browser storage contains no session/auth tokens
  const storage = await page.evaluate(() => ({
    local: { ...localStorage },
    session: { ...sessionStorage },
  }));
  assert.deepEqual(storage.session, {});
  assert.equal(Object.keys(storage.local).filter((k) => k !== 'theme').length, 0);
  console.log('PASS | Browser storage clean (no auth/CSRF tokens in localStorage/sessionStorage):', JSON.stringify(storage));

  // Temporarily edit part 1 name to XSS payload via UI and verify it renders as escaped text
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
    assert.equal(alertPopped, false, 'XSS dialog triggered!');
    assert.equal(await page.locator('main img').count(), 0, 'XSS img element injected!');
    console.log('PASS | Browser XSS test: <img src=x onerror=alert(1)> rendered strictly as text; 0 dialogs, 0 img nodes');
  } finally {
    // Restore original part name
    await page.getByRole('link', { name: '<img src=x onerror=alert(1)>', exact: true }).click();
    await page.getByRole('button', { name: 'Edit details' }).click();
    await page.getByLabel('Name').fill('Ball bearing 6204');
    await page.getByRole('button', { name: 'Save changes' }).click();
    await page.getByText('Saved.').waitFor();
    await page.getByRole('button', { name: 'Close' }).click();
  }

  await page.locator('#sidebar').getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();

  // Auditor UI verification
  await uiSignIn('sara.auditor');
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Audit log', exact: true }).click();
  await page.getByRole('button', { name: 'Check integrity' }).click();
  const intactMsg = await page.getByText(/entries are intact/).textContent();
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Alerts', exact: true }).click();
  await page.getByRole('heading', { name: 'Last 14 days', exact: true }).waitFor();
  console.log('PASS | Auditor UI:', intactMsg);

  // List Mailpit messages (subjects and recipients only, no tokens printed)
  const msgs = await (await fetch(`${MAIL}/api/v1/messages?limit=50`)).json();
  const summary = (msgs.messages ?? []).map((m) => ({
    to: (m.To ?? []).map((t) => t.Address),
    subject: m.Subject,
  }));
  console.log('Mailpit messages summary:', JSON.stringify(summary));
} finally {
  await context.close();
  fs.rmSync(profile, { recursive: true, force: true });
}
