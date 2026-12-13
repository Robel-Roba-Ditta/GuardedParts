import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { BASE, ROOT, SEED, clearLimits, nextCode } from './lib.mjs';

const require = createRequire(import.meta.url);
const { chromium } = require('../tests/node_modules/playwright-core');

const res = await fetch(`${BASE}/`);
const csp = res.headers.get('content-security-policy') || '';
assert.doesNotMatch(csp, /'unsafe-inline'/i, `CSP still contains unsafe-inline: ${csp}`);
assert.match(csp, /style-src 'self'/);
assert.match(csp, /style-src-elem 'self'/);

clearLimits();
const spki = new crypto.X509Certificate(fs.readFileSync(path.join(ROOT, 'certs', 'web.crt'))).publicKey.export({ type: 'spki', format: 'der' });
const pin = crypto.createHash('sha256').update(spki).digest('base64');
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-csp-'));
const context = await chromium.launchPersistentContext(profile, {
  channel: 'chrome',
  headless: true,
  viewport: { width: 1280, height: 800 },
  args: [`--ignore-certificate-errors-spki-list=${pin}`],
});
const page = context.pages()[0] ?? (await context.newPage());
page.setDefaultTimeout(30_000);

const cspViolations = [];
const pageErrors = [];
await page.addInitScript(() => {
  window.__cspViolations = [];
  document.addEventListener('securitypolicyviolation', (e) => {
    window.__cspViolations.push({ directive: e.violatedDirective, effective: e.effectiveDirective, uri: e.blockedURI, sample: e.sample });
  });
});
page.on('pageerror', (e) => pageErrors.push(e.message));
page.on('console', (m) => {
  if (m.type() === 'error' && /Content Security Policy|violat/i.test(m.text())) cspViolations.push(m.text());
});

async function signInUi(username) {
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
  // Check registration screen renders cleanly
  await page.goto(`${BASE}/register`);
  await page.getByRole('heading', { name: 'Create an account', exact: true }).waitFor();
  assert.equal(await page.locator('#root [style]').count(), 0);

  // Check Manager dashboard (RackMap, Meter, Ranked, Avatar)
  await signInUi('hana.manager');
  await page.getByRole('link', { name: /Bay A-03/ }).waitFor();
  assert.equal(await page.locator('#root [style]').count(), 0);
  assert.ok((await page.locator('svg rect').count()) > 0, 'Expected SVG chart bars to render');

  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Parts', exact: true }).click();
  await page.getByRole('heading', { name: 'Parts', exact: true }).waitFor();
  assert.equal(await page.locator('#root [style]').count(), 0);
  await page.locator('#sidebar').getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();

  // Check Auditor Alerts (Columns) and Users (Avatar)
  await signInUi('sara.auditor');
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Alerts', exact: true }).click();
  await page.getByRole('heading', { name: 'Last 14 days', exact: true }).waitFor();
  assert.ok((await page.locator('figure svg').count()) >= 3);
  assert.equal(await page.locator('#root [style]').count(), 0);

  const inPageViolations = await page.evaluate(() => window.__cspViolations);
  assert.deepEqual(inPageViolations, [], `In-page CSP violations: ${JSON.stringify(inPageViolations)}`);
  assert.deepEqual(cspViolations, [], `Console CSP violations: ${JSON.stringify(cspViolations)}`);
  assert.deepEqual(pageErrors, [], `Page errors: ${JSON.stringify(pageErrors)}`);
  console.log('PASS | Stage 4.3: zero unsafe-inline in CSP, zero [style] attributes in DOM, all SVG/Tailwind charts render cleanly with 0 CSP violations');
} finally {
  await context.close();
  fs.rmSync(profile, { recursive: true, force: true });
}
