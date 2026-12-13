/**
 * Browser tests of the real interface against STAGING, run after e2e.mjs:  node tests/ui.mjs
 * Uses the installed Microsoft Edge; fingerprint sign-in uses a virtual authenticator.
 */
import axe from 'axe-core';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright-core';

const ENV_FILE = '.env.staging';
const PROJECT = 'guardedparts-staging';
const env = Object.fromEntries(fs.readFileSync(ENV_FILE, 'utf8').split('\n').filter((l) => l.includes('=') && !l.startsWith('#'))
  .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).trim()]));
const BASE = env.APP_ORIGIN;
const SHOTS = 'docs/screenshots';
fs.mkdirSync(SHOTS, { recursive: true });

const sql = (q) => execFileSync('docker', ['compose', '-p', PROJECT, '--env-file', ENV_FILE, 'exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', 'guardedparts', '-tAc', q], { encoding: 'utf8' }).trim();
// Start from un-enrolled demo accounts so the enrolment screens are exercised.
sql(`UPDATE "User" SET "totpEnabled"=false, "totpSecret"=NULL, "totpLastStep"=0, "failedLogins"=0, "lockedUntil"=NULL; DELETE FROM "Passkey"; DELETE FROM "RateHit" WHERE key NOT LIKE 'config:%'`);

const base32 = (s) => Buffer.from([...s].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('').match(/.{8}/g).map((b) => parseInt(b, 2)));
const totp = (secret) => {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = crypto.createHmac('sha1', base32(secret)).update(msg).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
};

const results = [];
async function check(ids, name, fn) {
  try {
    await fn();
    results.push({ ids: [ids].flat(), name, ok: true });
    console.log(`PASS  ${[ids].flat().join(',')}  ${name}`);
  } catch (e) {
    results.push({ ids: [ids].flat(), name, ok: false, error: e.message });
    console.log(`FAIL  ${[ids].flat().join(',')}  ${name}\n      ${e.message.split('\n')[0]}`);
  }
}

// Trust exactly the staging server key, so the browser treats the site as secure.
const spki = new crypto.X509Certificate(fs.readFileSync('certs/web.crt')).publicKey.export({ type: 'spki', format: 'der' });
const pin = crypto.createHash('sha256').update(spki).digest('base64');
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-ui-'));
const context = await chromium.launchPersistentContext(profile, {
  channel: 'msedge', headless: true, viewport: { width: 1280, height: 800 },
  args: [`--ignore-certificate-errors-spki-list=${pin}`],
});
const page = context.pages()[0] ?? (await context.newPage());
page.setDefaultTimeout(30_000);
const problems = [];
page.on('console', (m) => { if (/Content Security Policy|Refused to/i.test(m.text())) problems.push(m.text()); });
page.on('pageerror', (e) => problems.push(e.message));
let popped = false;
page.on('dialog', async (d) => { popped = true; await d.dismiss(); });

const cdp = await context.newCDPSession(page);
await cdp.send('WebAuthn.enable');
await cdp.send('WebAuthn.addVirtualAuthenticator', {
  options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
});

const violations = [];
/** Waits until no request has been open for a moment and the fonts are ready. */
let busy = 0;
let lastChange = Date.now();
page.on('request', () => { busy++; lastChange = Date.now(); });
for (const done of ['requestfinished', 'requestfailed']) page.on(done, () => { busy = Math.max(0, busy - 1); lastChange = Date.now(); });
async function settle() {
  const start = Date.now();
  while ((busy > 0 || Date.now() - lastChange < 500) && Date.now() - start < 10_000) await page.waitForTimeout(100);
  await page.evaluate(() => document.fonts.ready.then(() => true));
}
async function audit(label) {
  await settle();
  await page.evaluate(axe.source);
  const r = await page.evaluate(() => window.axe.run(document, { runOnly: ['wcag2a', 'wcag2aa'] }));
  for (const v of r.violations) violations.push(`${label}: ${v.id} (${v.nodes.length}) ${v.nodes[0].target}`);
}
async function shot(name) {
  await settle();
  await page.screenshot({ path: `${SHOTS}/${name}.png` });
}
const heading = (name) => page.getByRole('heading', { name, exact: true }).waitFor();
const nav = (name) => page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name, exact: true }).click();

const secrets = {};
async function signIn(user) {
  await page.goto(BASE);
  await page.getByLabel('Username').fill(user);
  await page.getByLabel('Password').fill(env.SEED_PASSWORD);
  await page.getByRole('button', { name: 'Continue' }).click();
  await heading('Set up two-step sign-in');
  const text = await page.getByText('Cannot scan?').textContent();
  secrets[user] = text.split('key: ')[1].trim();
  await page.getByLabel('6-digit code').fill(totp(secrets[user]));
  if (user === 'hana.manager') await shot('02-enrol');
  await page.getByRole('button', { name: 'Turn on two-step sign-in' }).click();
  await heading('Save your backup codes');
  await page.getByRole('button', { name: 'I have saved them' }).click();
  await page.getByRole('navigation', { name: 'Main' }).waitFor();
}
const signOut = async () => {
  await page.locator('#sidebar').getByRole('button', { name: 'Sign out', exact: true }).click();
  await heading('Sign in');
};

await check(['1.3-1'], 'registration form shows live password guidance and the four fields only', async () => {
  await page.goto(`${BASE}/register`);
  await heading('Create an account');
  const create = page.getByRole('button', { name: 'Create account' });
  assert.equal(await create.isDisabled(), true, 'button must start disabled');
  await page.getByLabel('Full name').fill('Meron Alemu');
  await page.getByLabel('Username').fill('Bad Name');
  await page.getByLabel('Email').fill('meron@example');
  await page.getByText('Use 3 to 32 lower case letters').waitFor();
  await page.getByLabel('Password').fill('Meron-Alemu-2026!');
  await page.getByText('Needed: Not your name, username or email').waitFor();
  await page.getByLabel('Username').fill('meron.alemu');
  await page.getByLabel('Email').fill('meron@example.com');
  await page.getByLabel('Password').fill('Tr7!vexed-Otter-lamp');
  assert.equal(await create.isDisabled(), false, 'button must enable when every rule passes');
  await create.click(); // the browser solves the built-in CAPTCHA before sending
  await page.getByText('Check your email for a confirmation link.').waitFor();
  await page.getByRole('link', { name: 'Back to sign in' }).click();
  await page.getByRole('link', { name: 'Create an account' }).click();
  await heading('Create an account');
  await page.getByLabel('Password').fill('Ab1!');
  assert.equal(await create.isDisabled(), true);
  await page.getByText('Needed: At least 12 characters').waitFor();
  await page.getByText('Done: A symbol').waitFor();
  assert.equal(await page.locator('form input').count(), 4);
  await audit('register');
  await shot('01-register');
  await page.goto(BASE);
  await audit('sign-in');
  await shot('00-sign-in');
});

await check('1.5-3', 'authenticator enrolment through the browser with backup codes', async () => {
  await signIn('hana.manager');
});

await check(['4.1-3'], 'script in a part name is shown as text and never runs', async () => {
  await shot('03-today-manager');
  await audit('today');
  await nav('Parts');
  await page.getByText('<img src=x onerror=alert(1)>').first().waitFor();
  await audit('parts');
  await shot('04-parts');
  assert.equal(popped, false);
  assert.equal(await page.locator('main img').count(), 0);
  await page.getByRole('link', { name: 'Ball bearing 6204' }).click();
  await heading('Ball bearing 6204');
  await page.getByText('Verified').first().waitFor();
  await audit('bin card');
  await shot('05-bin-card');
});

await check('1.2-5', 'fingerprint sign-in can be added and used, with the authenticator app as fallback', async () => {
  await page.getByRole('link', { name: /Hana Bekele/ }).click();
  await heading('Your account');
  await page.getByRole('button', { name: 'Add this device' }).click();
  await page.getByText('Device added.').waitFor();
  await audit('account');
  await shot('06-account');
  await signOut();
  await page.getByLabel('Username').fill('hana.manager');
  await page.getByLabel('Password').fill(env.SEED_PASSWORD);
  await page.getByRole('button', { name: 'Continue' }).click();
  await heading('Enter your code');
  await page.getByLabel('Code').waitFor(); // fallback stays available
  await page.getByRole('button', { name: 'Use fingerprint or face' }).click();
  await page.getByRole('navigation', { name: 'Main' }).waitFor();
  await signOut();
});

await check(['2.4-3', '2.3-3'], 'auditor sees the log, integrity check, alerts and trend dashboard', async () => {
  await signIn('sara.auditor');
  assert.equal(await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Parts' }).count(), 0);
  await nav('Audit log');
  await page.getByRole('button', { name: 'Check integrity' }).click();
  await page.getByText(/entries are intact/).waitFor();
  await audit('audit log');
  await shot('07-audit-log');
  await nav('Alerts');
  await heading('Last 14 days');
  await audit('alerts');
  await shot('08-alerts');
  await nav('Users');
  await heading('Phishing awareness exercise');
  await audit('users');
  await shot('09-users');
  await signOut();
});

await check(['6.3-1'], 'every user can open the awareness guidance', async () => {
  await signIn('samuel.tech');
  assert.equal(await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Audit log' }).count(), 0);
  await nav('Guidance');
  for (const topic of ['Phishing', 'Passwords', 'Two-step sign-in', 'Reporting an incident']) await heading(topic);
  await audit('guidance');
  await shot('10-guidance');
  await page.setViewportSize({ width: 390, height: 780 });
  await page.getByRole('button', { name: 'Open menu' }).click();
  await nav('Parts');
  await heading('Parts');
  await shot('11-mobile-parts');
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(overflow <= 0, `page scrolls sideways by ${overflow}px on a phone`);
  await page.setViewportSize({ width: 1280, height: 800 });
  await signOut();
});

await check('1.1-2', 'administrator interface has users and backups but no stock or logs', async () => {
  await signIn('abel.admin');
  const links = await page.getByRole('navigation', { name: 'Main' }).getByRole('link').allTextContents();
  assert.deepEqual(links, ['Today', 'Users', 'Role changes', 'Alerts', 'Backups', 'Guidance']);
  await nav('Backups');
  await heading('Backups');
  await audit('backups');
  await shot('12-backups');
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.waitForFunction(() => document.documentElement.dataset.theme === 'dark');
  await audit('backups dark');
  await shot('13-dark');
});

await check('4.3-1', 'no Content-Security-Policy violations or script errors on any screen', async () => {
  assert.deepEqual(problems, []);
});
await check('ui-accessibility', 'no WCAG 2 A/AA violations found by axe on the screens visited', async () => {
  assert.deepEqual(violations, []);
});

await context.close();
fs.rmSync(profile, { recursive: true, force: true });
if (violations.length) console.log('\n' + violations.join('\n'));
fs.writeFileSync('docs/test-results/ui.json', JSON.stringify({ ranAt: new Date().toISOString(), target: PROJECT, results, violations }, null, 1));
const failed = results.filter((r) => !r.ok).length;
console.log(`\n${results.length - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
