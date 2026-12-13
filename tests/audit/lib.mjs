import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);
const { decryptText, key } = require('../../backend/dist/crypto');

export function findBash() {
  if (process.env.GIT_BASH_BIN) return process.env.GIT_BASH_BIN;
  if (process.platform !== 'win32') return 'bash';
  const candidates = [
    path.join(process.env.ProgramFiles || '', 'Git', 'bin', 'bash.exe'),
    path.join(process.env['ProgramFiles(x86)'] || '', 'Git', 'bin', 'bash.exe'),
  ].filter(Boolean);
  return candidates.find((p) => fs.existsSync(p)) ?? 'bash';
}

export const ROOT = process.cwd();
export const env = Object.fromEntries(
  fs.readFileSync(path.join(ROOT, '.env'), 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.includes('=') && !l.startsWith('#'))
    .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).trim()]),
);

for (const k of ['DATA_KEY', 'LOG_KEY', 'HMAC_KEY', 'PII_KEY']) {
  if (env[k]) process.env[k] = env[k];
}

export const BASE = env.APP_ORIGIN || 'https://localhost:8443';
export const HTTP_BASE = `http://localhost:${env.HTTP_PORT || 8080}`;
export const MAIL = `http://localhost:${env.MAIL_PORT || 8025}`;
export const SEED = env.SEED_PASSWORD;
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function dc(args, { input, allowFail, env: extraEnv } = {}) {
  try {
    return execFileSync('docker', ['compose', ...args], {
      encoding: 'utf8',
      input,
      env: extraEnv ? { ...process.env, ...extraEnv } : process.env,
      stdio: ['pipe', 'pipe', 'pipe'],
      maxBuffer: 64e6,
    });
  } catch (e) {
    if (allowFail) return `FAILED ${e.stdout ?? ''}${e.stderr ?? ''}`;
    throw new Error(`docker compose ${args.slice(0, 4).join(' ')}: ${String(e.stderr).slice(-500)}`);
  }
}

export const sql = (q, dbName = 'guardedparts') =>
  dc(['exec', '-T', 'db', 'psql', '-U', 'postgres', '-d', dbName, '-v', 'ON_ERROR_STOP=1', '-tAc', q]).trim().replace(/\r/g, '');

export const clearLimits = () => sql(`DELETE FROM "RateHit" WHERE key NOT LIKE 'config:%'`);

const base32 = (s) => Buffer.from([...s].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('').match(/.{8}/g).map((b) => parseInt(b, 2)));

export function totpAt(secret, step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', base32(secret)).update(msg).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

export function getTotpInfo(username) {
  const row = sql(`SELECT coalesce("totpSecret",'')||'|'||"totpLastStep" FROM "User" WHERE username='${username}'`);
  const [enc, lastStep] = row.split('|');
  return { secret: enc ? decryptText(enc, key('DATA_KEY')) : null, lastStep: Number(lastStep || 0) };
}

export async function nextCode(username) {
  for (;;) {
    const { secret, lastStep } = getTotpInfo(username);
    assert.ok(secret, `No TOTP secret in DB for ${username}`);
    const now = Math.floor(Date.now() / 30_000);
    const step = Math.max(lastStep + 1, now);
    if (step <= now + 1) {
      return { code: totpAt(secret, step), step, secret };
    }
    await sleep(2000);
  }
}

export class Client {
  jar = {};
  async req(method, p, body, o = {}) {
    const headers = { ...o.headers };
    const cookies = Object.entries(this.jar)
      .filter(([n]) => n !== '__Secure-refresh' || p.startsWith('auth/'))
      .map(([n, v]) => `${n}=${v}`).join('; ');
    if (cookies) headers.cookie = cookies;
    if (this.jar['__Host-csrf'] && o.csrf !== false) headers['x-csrf-token'] = this.jar['__Host-csrf'];
    let payload = body;
    if (body !== undefined && !(body instanceof FormData)) {
      headers['content-type'] = 'application/json';
      payload = typeof body === 'string' ? body : JSON.stringify(body);
    }
    for (let attempt = 0; ; attempt++) {
      const res = await fetch(`${BASE}/api/${p}`, { method, headers, body: payload, redirect: 'manual' });
      const raw = Buffer.from(await res.arrayBuffer());
      let json;
      try { json = JSON.parse(raw); } catch {}
      if (res.status === 429 && !json && !o.noRetry429 && attempt < 25) {
        await sleep(2500);
        continue;
      }
      for (const c of res.headers.getSetCookie()) {
        const kv = c.split(';')[0];
        const i = kv.indexOf('=');
        if (kv.slice(i + 1)) this.jar[kv.slice(0, i)] = kv.slice(i + 1);
        else delete this.jar[kv.slice(0, i)];
      }
      return { status: res.status, body: json, raw, text: raw.toString(), headers: res.headers, setCookies: res.headers.getSetCookie() };
    }
  }
}

export async function signIn(username, password = SEED) {
  for (let tryMfa = 0; tryMfa < 2; tryMfa++) {
    const c = new Client();
    const r = await c.req('POST', 'auth/login', { username, password });
    assert.equal(r.status, 201, `login ${username}: ${r.status} ${r.text}`);
    let backupCodes;
    if (r.body.next === 'enroll') {
      const s = await c.req('POST', 'auth/mfa/setup', {});
      assert.equal(s.status, 201, `mfa/setup ${username}: ${s.text}`);
      const now = Math.floor(Date.now() / 30_000);
      const v = await c.req('POST', 'auth/mfa/verify', { code: totpAt(s.body.secret, now) });
      assert.equal(v.status, 201, `mfa enroll ${username}: ${v.status} ${v.text}`);
      backupCodes = v.body.backupCodes;
      return { client: c, mfaRes: v, backupCodes };
    }
    const { code } = await nextCode(username);
    const v = await c.req('POST', 'auth/mfa/verify', { code });
    if (v.status === 401 && v.body?.code === 'BAD_CODE' && tryMfa === 0) {
      await sleep(31_000);
      continue;
    }
    assert.equal(v.status, 201, `mfa ${username}: ${v.status} ${v.text}`);
    return { client: c, mfaRes: v };
  }
}

export async function stepUpAndDo(client, username, method, p, body) {
  let r = await client.req(method, p, body);
  if (r.status === 403 && r.body?.code === 'STEP_UP') {
    const { code } = await nextCode(username);
    const s = await client.req('POST', 'auth/step-up', { code });
    assert.equal(s.status, 201, `step-up ${username}: ${s.text}`);
    r = await client.req(method, p, body);
  }
  return r;
}

export async function mailsFor(to) {
  const r = await (await fetch(`${MAIL}/api/v1/search?limit=100&query=${encodeURIComponent(`to:${to}`)}`)).json();
  const out = [];
  for (const m of r.messages ?? []) {
    const full = await (await fetch(`${MAIL}/api/v1/message/${m.ID}`)).json();
    out.push({ id: m.ID, subject: full.Subject, text: full.Text, created: full.Created });
  }
  out.sort((a, b) => Date.parse(b.created) - Date.parse(a.created));
  return out;
}
