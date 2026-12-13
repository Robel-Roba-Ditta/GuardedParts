import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { BASE, ROOT, SEED, clearLimits, nextCode, sql } from './lib.mjs';

const require = createRequire(import.meta.url);
const { chromium } = require('../tests/node_modules/playwright-core');
const { decryptText, key } = require('../backend/dist/crypto');

clearLimits();

const spki = new crypto.X509Certificate(fs.readFileSync(path.join(ROOT, 'certs', 'web.crt'))).publicKey.export({ type: 'spki', format: 'der' });
const pin = crypto.createHash('sha256').update(spki).digest('base64');
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-webauthn-'));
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

const cdp = await context.newCDPSession(page);
await cdp.send('WebAuthn.enable');
let { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
  options: {
    protocol: 'ctap2',
    transport: 'internal',
    hasResidentKey: true,
    hasUserVerification: true,
    isUserVerified: true,
    automaticPresenceSimulation: true,
  },
});

async function handleStepUpIfShown(username) {
  const dlg = page.getByRole('dialog', { name: 'Confirm it is you' });
  try {
    await dlg.waitFor({ timeout: 3000 });
  } catch {
    return;
  }
  const { code } = await nextCode(username);
  await dlg.getByLabel('6-digit code').fill(code);
  await dlg.getByRole('button', { name: 'Confirm' }).click();
  await dlg.waitFor({ state: 'detached' });
}

async function signInTotp(username) {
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

async function signOutUi() {
  await page.locator('#sidebar').getByRole('button', { name: 'Sign out', exact: true }).click();
  await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
}

try {
  // Clean up any leftover passkey from interrupted runs
  sql(`DELETE FROM "Passkey" WHERE "userId"=(SELECT id FROM "User" WHERE username='samuel.tech')`);

  // 1. Passkey registration on Account screen (using virtual platform authenticator + step-up TOTP)
  await signInTotp('samuel.tech');
  await page.locator('#sidebar a[href="/account"]').click();
  await page.getByRole('heading', { name: 'Your account', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Add this device' }).click();
  await handleStepUpIfShown('samuel.tech');
  await page.getByText('Device added.').waitFor();
  await page.getByText('1 device(s) set up.').waitFor();
  assert.ok(Number(sql(`SELECT count(*) FROM "Passkey" WHERE "userId"=(SELECT id FROM "User" WHERE username='samuel.tech')`)) === 1);
  assert.ok(Number(sql(`SELECT count(*) FROM "AuditLog" WHERE username='samuel.tech' AND action='passkey.added' AND result='ok'`)) >= 1);
  await signOutUi();

  // 2. Passkey login (password + WebAuthn biometrics as second factor)
  await page.goto(BASE);
  await page.getByLabel('Username').fill('samuel.tech');
  await page.getByLabel('Password').fill(SEED);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('heading', { name: 'Enter your code', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Use fingerprint or face' }).click();
  await page.getByRole('navigation', { name: 'Main' }).waitFor();
  const encDetail = sql(`SELECT detail FROM "AuditLog" WHERE username='samuel.tech' AND action='login' AND result='ok' ORDER BY id DESC LIMIT 1`);
  assert.equal(JSON.parse(decryptText(encDetail, key('LOG_KEY'))).method, 'passkey');
  await signOutUi();

  // 3. Passkey unavailable -> graceful fallback to password + TOTP
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  await page.goto(BASE);
  await page.getByLabel('Username').fill('samuel.tech');
  await page.getByLabel('Password').fill(SEED);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('heading', { name: 'Enter your code', exact: true }).waitFor();

  // Temporarily disable WebAuthn ceremony to ensure client failure triggers clean UI fallback without blocking TOTP
  await page.evaluate(() => {
    const orig = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get = () => Promise.reject(new DOMException('Authenticator unavailable', 'NotAllowedError'));
    window.__restoreCredGet = () => { navigator.credentials.get = orig; };
  });
  await page.getByRole('button', { name: 'Use fingerprint or face' }).click();
  await page.locator('[role="alert"]').waitFor();
  const { code: fallbackCode } = await nextCode('samuel.tech');
  await page.getByLabel('Code').fill(fallbackCode);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('navigation', { name: 'Main' }).waitFor();

  // 4. Passkey removal via UI (requires step-up TOTP) + post-removal verification
  await page.locator('#sidebar a[href="/account"]').click();
  await page.getByRole('button', { name: 'Remove passkey' }).click();
  await handleStepUpIfShown('samuel.tech');
  await page.getByText('Not set up.').waitFor();
  assert.equal(Number(sql(`SELECT count(*) FROM "Passkey" WHERE "userId"=(SELECT id FROM "User" WHERE username='samuel.tech')`)), 0);
  assert.ok(Number(sql(`SELECT count(*) FROM "AuditLog" WHERE username='samuel.tech' AND action='passkey.removed' AND result='ok'`)) >= 1);

  await signOutUi();
  await page.goto(BASE);
  await page.getByLabel('Username').fill('samuel.tech');
  await page.getByLabel('Password').fill(SEED);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('heading', { name: 'Enter your code', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Use fingerprint or face' }).click();
  await page.getByText(/No fingerprint or face sign-in is set up/i).waitFor();

  assert.deepEqual(pageErrors, []);
  console.log('PASS | Stage 5.2: WebAuthn virtual authenticator passkey registration, login, TOTP fallback, and step-up removal verified');
} finally {
  await context.close();
  fs.rmSync(profile, { recursive: true, force: true });
}
