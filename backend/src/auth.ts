import { Body, Controller, Delete, Get, HttpException, Logger, Param, Post, Put, Req as Request, Res } from '@nestjs/common';
import type { User } from '@prisma/client';
import {
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import argon2 from 'argon2';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import type { Response } from 'express';
import { authenticator } from 'otplib';
import QRCode from 'qrcode';
import { z } from 'zod';
import { Audit, Db, Mailer } from './core';
import { decryptText, encryptText, hmac, key, randomToken, reveal, revealSecret, sealEmail, sealName, sealSecret, sha256 } from './crypto';
import {
  ACCESS_MS,
  BeforeMfa,
  Public,
  RateLimiter,
  Req,
  Sessions,
  StepUp,
  clearSessionCookies,
  clientIp,
  fail,
  parse,
  setSessionCookies,
} from './http';
import { CAPTCHA_BITS, passwordProblems, permissionsOf, solves } from './policy';

const LOCK_AFTER = 5;
const LOCK_MS = 15 * 60_000;
const ARGON = {
  type: 2 as const, // argon2id
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
};

export const hashPassword = (pw: string) => argon2.hash(pw, ARGON);
// Erased and masked accounts have no usable hash.
const verifyPassword = (hash: string, pw: string) => argon2.verify(hash, pw).catch(() => false);

const username = z
  .string()
  .regex(/^[a-z][a-z0-9._-]{2,31}$/, 'use 3 to 32 lower case letters, digits, dots or dashes')
  .refine((u) => u !== 'system' && !u.startsWith('erased-'), 'that name is reserved');
const email = z
  .string()
  .email()
  .max(120)
  .transform((s) => s.toLowerCase());
const fullName = z
  .string()
  .trim()
  .min(2)
  .max(80)
  .regex(/^[\p{L}\p{M} .'-]+$/u, 'letters and spaces only');
const password = z.string().min(1).max(128);
const code = z.string().trim().min(6).max(20);
const b64u = z
  .string()
  .min(1)
  .max(8192)
  .regex(/^[A-Za-z0-9_-]+=*$/, 'invalid base64url');
const webauthnBase = {
  id: b64u,
  rawId: b64u,
  type: z.literal('public-key'),
  authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
  clientExtensionResults: z.record(z.string(), z.unknown()).default({}),
};
const passkeyRegSchema = z
  .object({
    ...webauthnBase,
    response: z
      .object({
        clientDataJSON: b64u,
        attestationObject: b64u,
        authenticatorData: b64u.optional(),
        transports: z.array(z.string().max(40)).max(10).optional(),
        publicKeyAlgorithm: z.number().int().optional(),
        publicKey: b64u.optional(),
      })
      .strict(),
  })
  .strict();
const passkeyAuthSchema = z
  .object({
    ...webauthnBase,
    response: z
      .object({
        clientDataJSON: b64u,
        authenticatorData: b64u,
        signature: b64u,
        userHandle: b64u.nullable().optional(),
      })
      .strict(),
  })
  .strict();

let localBreachedCache: Set<string> | null = null;
function localBreachedSet(): Set<string> {
  if (localBreachedCache) return localBreachedCache;
  const raw = gunzipSync(readFileSync(join(__dirname, 'data', 'breached-top100k.txt.gz'))).toString('utf8');
  localBreachedCache = new Set(raw.split('\n').filter(Boolean));
  return localBreachedCache;
}

function isLocallyBreached(pw: string): boolean {
  const set = localBreachedSet();
  return set.has(pw) || set.has(pw.toLowerCase());
}

/** Have I Been Pwned range API with bundled local top-100k fallback and HIBP_FAIL_MODE ('fallback' | 'closed'). */
export async function breached(pw: string): Promise<boolean> {
  if (isLocallyBreached(pw)) return true;
  if (process.env.HIBP === 'off') return false;
  const h = createHash('sha1').update(pw).digest('hex').toUpperCase(); // required by the HIBP protocol
  const retries = process.env.NODE_ENV === 'test' ? 1 : 3;
  let reason = '';
  for (let attempt = 0; attempt < retries; attempt++) {
    if (attempt) await new Promise((r) => setTimeout(r, attempt * 1000));
    try {
      const r = await fetch(`https://api.pwnedpasswords.com/range/${h.slice(0, 5)}`, {
        headers: { 'Add-Padding': 'true' },
        signal: AbortSignal.timeout(5000),
      });
      if (!r.ok) {
        reason = `HTTP ${r.status}`;
        continue;
      }
      const hit = (await r.text()).split('\n').find((l) => l.startsWith(h.slice(5)));
      return !!hit && Number(hit.split(':')[1]) > 0;
    } catch (e) {
      reason = (e as { cause?: { code?: string } }).cause?.code ?? (e as Error).name;
    }
  }
  const failMode = (process.env.HIBP_FAIL_MODE ?? 'fallback').toLowerCase();
  new Logger('PasswordCheck').warn(
    `Breach list unreachable (${reason}); fail_mode=${failMode}${failMode === 'closed' ? ' (rejecting)' : ' (local top-100k enforced)'}.`,
  );
  if (failMode === 'closed') {
    throw fail(503, 'Password breach verification is temporarily unavailable. Please try again later.');
  }
  return false;
}

export async function assertGoodPassword(pw: string, context: string[]) {
  const problems = passwordProblems(pw, context);
  if (problems.length) throw fail(400, problems.join(' '));
  if (await breached(pw)) throw fail(400, 'This password appears in known data breaches. Choose a different one.');
}

const CAPTCHA_MS = 10 * 60_000;
const captchaMinMs = () => Math.max(0, Number(process.env.CAPTCHA_MIN_MS ?? 2000) || 2000);
const recaptchaMinScore = () => {
  const n = Number(process.env.RECAPTCHA_MIN_SCORE ?? 0.5);
  return Number.isFinite(n) && n >= 0 && n <= 1 ? n : 0.5;
};
const notHuman = () => fail(400, 'The automated-use check failed. Try again.');

/** reCAPTCHA v3 when its keys are configured (fail-closed), otherwise hardened proof-of-work fallback. Never skipped. */
export async function assertHuman(token: string | undefined, action: string, ip: string, limiter: RateLimiter) {
  const secret = process.env.RECAPTCHA_SECRET;
  if (!secret) {
    const [salt, expires, signature, nonce] = (token ?? '').split('.');
    const exp = Number(expires);
    const issuedAt = exp - CAPTCHA_MS;
    if (!nonce || !Number.isFinite(exp) || signature !== hmac(`captcha:${salt}:${expires}`) || exp < Date.now()) {
      throw notHuman();
    }
    if (Date.now() - issuedAt < captchaMinMs() || !solves(salt, nonce)) throw notHuman();
    await limiter.hit(`captcha:${salt}`, 1, CAPTCHA_MS).catch(() => {
      throw notHuman();
    }); // each challenge works once
    return;
  }
  try {
    const r = await fetch('https://www.google.com/recaptcha/api/siteverify', {
      method: 'POST',
      body: new URLSearchParams({ secret, response: token ?? '', remoteip: ip }),
      signal: AbortSignal.timeout(5000),
    });
    if (!r.ok) {
      new Logger('Captcha').warn(`reCAPTCHA siteverify failed closed with HTTP ${r.status}`);
      throw notHuman();
    }
    const v = (await r.json()) as { success?: boolean; score?: number; action?: string };
    if (v?.success !== true || v?.action !== action || typeof v?.score !== 'number' || v.score < recaptchaMinScore()) {
      throw notHuman();
    }
  } catch (e) {
    if (e instanceof HttpException) throw e;
    new Logger('Captcha').warn(`reCAPTCHA siteverify unreachable (${(e as Error).message}); failing closed.`);
    throw notHuman();
  }
}

const origin = () => process.env.APP_ORIGIN!;
const rpID = () => new URL(origin()).hostname;

const publicUser = (u: User) => ({
  id: u.id,
  username: u.username,
  email: reveal(u.email),
  fullName: reveal(u.fullName),
  role: u.role,
  totpEnabled: u.totpEnabled,
  permissions: permissionsOf(u.role),
});

@Controller('auth')
export class AuthController {
  private dummyHashPromise?: Promise<string>;
  private dummyHash() {
    return (this.dummyHashPromise ??= hashPassword(randomToken()));
  }

  constructor(
    private db: Db,
    private audit: Audit,
    private mail: Mailer,
    private limiter: RateLimiter,
    private sessions: Sessions,
  ) {}

  private async sendToken(user: User, purpose: 'verify' | 'reset' | 'mfa-reset', path: string, subject: string) {
    const token = randomToken();
    await this.db.emailToken.create({
      data: { userId: user.id, purpose, hash: sha256(token), expiresAt: new Date(Date.now() + 30 * 60_000) },
    });
    // The token travels in the URL fragment, which browsers never send to servers or logs.
    await this.mail.send(
      reveal(user.email),
      subject,
      `${subject}\n\n${origin()}/${path}#${token}\n\nThe link works once and expires in 30 minutes.`,
    );
  }

  private async useToken(token: string, purpose: string) {
    const row = await this.db.emailToken.findUnique({ where: { hash: sha256(token) }, include: { user: true } });
    if (!row || row.purpose !== purpose || row.usedAt || row.expiresAt < new Date())
      throw fail(400, 'This link is invalid or has expired. Ask for a new one.');
    return row;
  }

  /**
   * The attempt is counted before it is judged, in one statement, so a burst of parallel requests
   * cannot get more than LOCK_AFTER answers. A success gives the reservation back.
   * `endSessions` is false where only the username is needed to reach this point, so that
   * guessing at someone's password cannot sign them out.
   */
  private async attempt(user: User, ip: string, action: string, endSessions: boolean, check: () => Promise<boolean>) {
    const event = { category: 'auth' as const, action, username: user.username, ip };
    const reserved = await this.db.user.updateMany({
      where: { id: user.id, failedLogins: { lt: LOCK_AFTER }, OR: [{ lockedUntil: null }, { lockedUntil: { lte: new Date() } }] },
      data: { failedLogins: { increment: 1 } },
    });
    if (!reserved.count) {
      await this.audit.record({ ...event, result: 'denied' });
      return false;
    }
    if (await check()) {
      await this.db.user.updateMany({ where: { id: user.id, failedLogins: { gt: 0 } }, data: { failedLogins: { decrement: 1 } } });
      return true;
    }
    await this.audit.record({ ...event, result: 'failed' });
    const locked = await this.db.user.updateMany({
      where: { id: user.id, failedLogins: { gte: LOCK_AFTER } },
      data: { failedLogins: 0, lockedUntil: new Date(Date.now() + LOCK_MS) },
    });
    if (locked.count) {
      if (endSessions) await this.sessions.revokeAll(user.id);
      await this.audit.record({ ...event, action: 'account.locked', result: 'ok' });
      await this.audit.alert('failed-logins', 'high', `Account ${user.username} locked after ${LOCK_AFTER} failed attempts.`);
      await this.mail.send(
        reveal(user.email),
        'Your GuardedParts account is locked',
        'Too many failed attempts. It unlocks in 15 minutes, or ask an administrator.',
      );
    }
    return false;
  }

  @Public()
  @Get('challenge')
  challenge() {
    const salt = randomToken(16);
    const expires = Date.now() + CAPTCHA_MS;
    return { salt, expires, bits: CAPTCHA_BITS, signature: hmac(`captcha:${salt}:${expires}`), minSubmitMs: captchaMinMs() };
  }

  @Public()
  @Post('register')
  async register(@Body() body: unknown, @Request() req: Req) {
    const d = parse(
      z
        .object({
          username,
          email,
          fullName,
          password,
          captcha: z.string().max(4000).optional(),
          website: z.string().max(200).optional(),
        })
        .strict(),
      body,
    );
    // Tries are limited generously; only requests that would create an account use the strict allowance,
    // so someone still looking for an acceptable password is not locked out.
    await this.limiter.hit(`register-try:${clientIp(req)}`, 30, 15 * 60_000);
    await this.limiter.hit(`register-try-email:${hmac(d.email)}`, 10, 15 * 60_000);
    if (d.website && d.website.trim().length > 0) {
      await this.audit.record({ category: 'auth', action: 'register.honeypot', result: 'denied', username: d.username, ip: clientIp(req) });
      throw notHuman();
    }
    await assertHuman(d.captcha, 'register', clientIp(req), this.limiter);
    await assertGoodPassword(d.password, [d.username, d.email.split('@')[0], ...d.fullName.split(' ')]);
    await this.limiter.hit(`register-user:${hmac(d.email)}`, 3, 3_600_000);
    await this.limiter.hit(`register:${clientIp(req)}`, 5, 3_600_000);
    const passwordHash = await hashPassword(d.password);
    const byEmail = await this.db.user.findUnique({ where: { email: sealEmail(d.email) } });
    const byName =
      (await this.db.user.findUnique({ where: { username: d.username } })) ??
      (await this.db.retiredName.findUnique({ where: { hash: hmac(d.username) } }));
    if (byEmail) {
      // Only notify when the email itself matches; never email an attacker-chosen address on username-only collisions.
      await this.mail.send(
        d.email,
        'GuardedParts registration',
        'Someone tried to register with this email address. If it was you, sign in or reset your password.',
      );
    } else if (byName) {
      await this.audit.record({
        category: 'auth',
        action: 'register.collision',
        result: 'denied',
        username: d.username,
        ip: clientIp(req),
      });
    } else {
      const user = await this.db.user.create({
        data: { username: d.username, email: sealEmail(d.email), fullName: sealName(d.fullName), passwordHash },
      });
      await this.sendToken(user, 'verify', 'verify', 'Confirm your GuardedParts email');
      await this.audit.record({ category: 'auth', action: 'register', username: user.username, ip: clientIp(req) });
    }
    return { message: 'Check your email for a confirmation link.' };
  }

  @Public()
  @Post('verify-email')
  async verify(@Body() body: unknown) {
    const { token } = parse(z.object({ token: z.string().max(100) }), body);
    const row = await this.useToken(token, 'verify');
    await this.db.$transaction([
      this.db.user.update({ where: { id: row.userId }, data: { emailVerified: true } }),
      this.db.emailToken.update({ where: { id: row.id }, data: { usedAt: new Date() } }),
    ]);
    await this.audit.record({ category: 'auth', action: 'email.verified', username: row.user.username });
    return { message: 'Email confirmed. You can sign in.' };
  }

  @Public()
  @Post('phish-click')
  async phishClick(@Body() body: unknown) {
    const { token } = parse(z.object({ token: z.string().max(100) }), body);
    const row = await this.db.emailToken.findUnique({ where: { hash: sha256(token) }, include: { user: true } });
    if (row?.purpose === 'phish' && !row.usedAt) {
      await this.db.emailToken.update({ where: { id: row.id }, data: { usedAt: new Date() } });
      await this.audit.record({ category: 'admin', action: 'awareness.phish-clicked', username: row.user.username });
    }
    return {};
  }

  @Public()
  @Post('login')
  async login(@Body() body: unknown, @Request() req: Req, @Res({ passthrough: true }) res: Response) {
    const d = parse(z.object({ username: z.string().max(64), password }).strict(), body);
    const ip = clientIp(req);
    const uname = d.username.trim().toLowerCase().slice(0, 64);
    await this.limiter.hit(`login-user:${uname}`, 10, 15 * 60_000, false);
    await this.limiter.hit(`login:${ip}`, 20, 15 * 60_000);
    const user = await this.db.user.findUnique({ where: { username: uname } });
    const wrong = fail(401, 'Wrong username or password, or the account is temporarily locked.');
    if (!user) {
      await verifyPassword(await this.dummyHash(), d.password); // keep response time similar for unknown users
      await this.audit.record({ category: 'auth', action: 'login', result: 'failed', username: uname.slice(0, 32), ip });
      await this.limiter.hit(`login-user:${uname}`, 10, 15 * 60_000, true).catch(() => undefined);
      throw wrong;
    }
    const valid = await verifyPassword(user.passwordHash, d.password);
    if (!(await this.attempt(user, ip, 'login', false, async () => valid))) {
      await this.limiter.hit(`login-user:${uname}`, 10, 15 * 60_000, true).catch(() => undefined);
      throw wrong;
    }
    if (!user.active) {
      await this.audit.record({
        category: 'auth',
        action: 'login',
        result: 'denied',
        username: user.username,
        ip,
        detail: { reason: 'disabled' },
      });
      throw wrong;
    }
    if (!user.emailVerified) {
      await this.audit.record({
        category: 'auth',
        action: 'login',
        result: 'denied',
        username: user.username,
        ip,
        detail: { reason: 'unverified' },
      });
      throw fail(403, 'Confirm your email first.');
    }
    await this.sessions.start(res, req, user.id, false);
    await this.audit.record({ category: 'auth', action: 'login.password', username: user.username, ip });
    return { next: user.totpEnabled ? 'code' : 'enroll' };
  }

  /** Returns a QR code. A user who already has MFA cannot replace it from here. */
  @BeforeMfa()
  @Post('mfa/setup')
  async setup(@Request() req: Req) {
    if (req.user.totpEnabled) throw fail(409, 'Two-step sign-in is already set up.');
    const secret = authenticator.generateSecret();
    await this.db.user.update({ where: { id: req.user.id }, data: { totpSecret: encryptText(secret, key('DATA_KEY')) } });
    const uri = authenticator.keyuri(req.user.username, 'GuardedParts', secret);
    return { qr: await QRCode.toDataURL(uri), secret };
  }

  private async checkTotp(user: User, value: string): Promise<boolean> {
    if (!user.totpSecret || !/^\d{6}$/.test(value)) return false;
    const delta = authenticator.clone({ window: 1 }).checkDelta(value, decryptText(user.totpSecret, key('DATA_KEY')));
    if (delta === null) return false;
    const step = Math.floor(Date.now() / 30_000) + delta;
    // Each code works once.
    const used = await this.db.user.updateMany({ where: { id: user.id, totpLastStep: { lt: step } }, data: { totpLastStep: step } });
    return used.count === 1;
  }

  private async completeMfa(req: Req, res: Response, method: string) {
    await this.db.session.update({ where: { id: req.session.id }, data: { revokedAt: new Date() } });
    await this.sessions.start(res, req, req.user.id, true, method === 'totp');
    await this.db.user.update({ where: { id: req.user.id }, data: { failedLogins: 0, lastLoginAt: new Date() } });
    await this.audit.record({ category: 'auth', action: 'login', username: req.user.username, ip: clientIp(req), detail: { method } });
  }

  private async newBackupCodes(userId: number) {
    const codes = Array.from({ length: 8 }, () => randomToken(8).replace(/[-_]/g, 'x').slice(0, 10));
    await this.db.$transaction([
      this.db.backupCode.deleteMany({ where: { userId } }),
      this.db.backupCode.createMany({ data: codes.map((c) => ({ userId, hash: hmac(c) })) }),
    ]);
    return codes;
  }

  @BeforeMfa()
  @Post('mfa/verify')
  async mfa(@Body() body: unknown, @Request() req: Req, @Res({ passthrough: true }) res: Response) {
    const d = parse(z.object({ code }).strict(), body);
    await this.limiter.hit(`mfa:${req.user.id}`, 10, 15 * 60_000);
    const enrolling = !req.user.totpEnabled;
    let method = 'totp';
    const ok = await this.attempt(req.user, clientIp(req), 'login.mfa', true, async () => {
      if (await this.checkTotp(req.user, d.code)) return true;
      if (enrolling) return false;
      const used = await this.db.backupCode.updateMany({
        where: { userId: req.user.id, hash: hmac(d.code), usedAt: null },
        data: { usedAt: new Date() },
      });
      method = 'backup-code';
      return used.count === 1;
    });
    if (!ok) throw fail(401, 'That code is not valid.', 'BAD_CODE');
    let backupCodes: string[] | undefined;
    if (enrolling) {
      await this.db.user.update({ where: { id: req.user.id }, data: { totpEnabled: true } });
      backupCodes = await this.newBackupCodes(req.user.id);
      await this.audit.record({ category: 'auth', action: 'mfa.enrolled', username: req.user.username, ip: clientIp(req) });
    }
    await this.completeMfa(req, res, method);
    return { backupCodes };
  }

  @Post('step-up')
  async stepUp(@Body() body: unknown, @Request() req: Req) {
    const d = parse(z.object({ code }).strict(), body);
    await this.limiter.hit(`mfa:${req.user.id}`, 10, 15 * 60_000);
    if (!(await this.attempt(req.user, clientIp(req), 'step-up', true, () => this.checkTotp(req.user, d.code))))
      throw fail(400, 'That code is not valid.');
    await this.db.session.update({ where: { id: req.session.id }, data: { mfaAt: new Date() } });
    return {};
  }

  @StepUp()
  @Post('mfa/backup-codes')
  async regenerate(@Request() req: Req) {
    await this.audit.record({ category: 'auth', action: 'mfa.backup-codes', username: req.user.username, ip: clientIp(req) });
    return { backupCodes: await this.newBackupCodes(req.user.id) };
  }

  /** Lost phone and codes: needs the password and a link sent to the verified email. */
  @Public()
  @Post('mfa/recover')
  async recoverMfa(@Body() body: unknown, @Request() req: Req) {
    const d = parse(z.object({ username: z.string().max(64), password }).strict(), body);
    const uname = d.username.trim().toLowerCase().slice(0, 64);
    await this.limiter.hit(`recover-user:${uname}`, 5, 3_600_000);
    await this.limiter.hit(`recover:${clientIp(req)}`, 15, 3_600_000);
    const user = await this.db.user.findUnique({ where: { username: uname } });
    if (user && (await this.attempt(user, clientIp(req), 'mfa.recover', false, () => verifyPassword(user.passwordHash, d.password))))
      await this.sendToken(user, 'mfa-reset', 'mfa-reset', 'Reset your GuardedParts two-step sign-in');
    return { message: 'If the details are right, a reset link is on its way to your email.' };
  }

  @Public()
  @Post('mfa/reset')
  async resetMfa(@Body() body: unknown) {
    const { token } = parse(z.object({ token: z.string().max(100) }), body);
    const row = await this.useToken(token, 'mfa-reset');
    await this.db.$transaction([
      this.db.user.update({ where: { id: row.userId }, data: { totpEnabled: false, totpSecret: null, totpLastStep: 0 } }),
      this.db.backupCode.deleteMany({ where: { userId: row.userId } }),
      this.db.passkey.deleteMany({ where: { userId: row.userId } }),
      this.db.emailToken.update({ where: { id: row.id }, data: { usedAt: new Date() } }),
    ]);
    await this.sessions.revokeAll(row.userId);
    await this.audit.record({ category: 'auth', action: 'mfa.reset', username: row.user.username });
    await this.audit.alert('mfa-reset', 'medium', `Two-step sign-in was reset for ${row.user.username}.`);
    return { message: 'Two-step sign-in removed. Sign in to set it up again.' };
  }

  @Public()
  @Post('password/forgot')
  async forgot(@Body() body: unknown, @Request() req: Req) {
    const d = parse(z.object({ email }).strict(), body);
    await this.limiter.hit(`forgot-user:${hmac(d.email)}`, 5, 3_600_000);
    await this.limiter.hit(`forgot:${clientIp(req)}`, 15, 3_600_000);
    const user = await this.db.user.findUnique({ where: { email: sealEmail(d.email) } });
    if (user?.emailVerified) await this.sendToken(user, 'reset', 'reset', 'Reset your GuardedParts password');
    return { message: 'If that email has an account, a reset link is on its way.' };
  }

  /** Identity is proved by the emailed link plus an authenticator or backup code when enrolled. */
  @Public()
  @Post('password/reset')
  async reset(@Body() body: unknown, @Request() req: Req) {
    const d = parse(z.object({ token: z.string().max(100), password, code: code.optional() }).strict(), body);
    await this.limiter.hit(`reset:${clientIp(req)}`, 10, 3_600_000);
    const row = await this.useToken(d.token, 'reset');
    const u = row.user;
    await this.limiter.hit(`reset-user:${u.id}`, 5, 3_600_000); // bounds code guessing
    if (u.totpEnabled) {
      let ok = !!d.code && (await this.checkTotp(u, d.code));
      if (!ok && d.code) {
        const used = await this.db.backupCode.updateMany({
          where: { userId: u.id, hash: hmac(d.code), usedAt: null },
          data: { usedAt: new Date() },
        });
        ok = used.count === 1;
      }
      if (!ok) {
        if (d.code)
          await this.audit.record({
            category: 'auth',
            action: 'password.reset',
            result: 'failed',
            username: u.username,
            ip: clientIp(req),
          });
        throw fail(400, 'Enter a current authenticator code or a backup code.');
      }
    }
    await assertGoodPassword(d.password, [u.username, reveal(u.email).split('@')[0], ...reveal(u.fullName).split(' ')]);
    await this.db.$transaction([
      this.db.user.update({
        where: { id: u.id },
        data: { passwordHash: await hashPassword(d.password), failedLogins: 0, lockedUntil: null },
      }),
      this.db.emailToken.updateMany({ where: { userId: u.id, purpose: 'reset' }, data: { usedAt: new Date() } }),
    ]);
    await this.sessions.revokeAll(u.id);
    await this.audit.record({ category: 'auth', action: 'password.reset', username: u.username, ip: clientIp(req) });
    return { message: 'Password changed. Sign in with the new one.' };
  }

  @Public()
  @Post('refresh')
  async refresh(@Request() req: Req, @Res({ passthrough: true }) res: Response) {
    const token = req.cookies?.['__Secure-refresh'];
    const hash = token ? sha256(token) : '';
    const s = hash ? await this.db.session.findUnique({ where: { refreshHash: hash } }) : null;
    if (!s) {
      // A rotated token coming back means it was copied: end that session.
      const stolen = hash ? await this.db.session.findFirst({ where: { usedRefresh: { has: hash } }, include: { user: true } }) : null;
      if (stolen && !stolen.revokedAt) {
        await this.db.session.update({ where: { id: stolen.id }, data: { revokedAt: new Date() } });
        await this.audit.alert('token-reuse', 'critical', `An old refresh token was reused for ${stolen.user.username}.`);
      }
      throw fail(401, 'Sign in to continue.');
    }
    if (s.revokedAt || s.expiresAt < new Date() || Date.now() - s.lastSeenAt.getTime() > 15 * 60_000)
      throw fail(401, 'Sign in to continue.');
    const access = randomToken();
    const next = randomToken();
    const rotated = await this.db.session.updateMany({
      where: { id: s.id, refreshHash: hash },
      data: {
        accessHash: sha256(access),
        refreshHash: sha256(next),
        usedRefresh: { push: hash },
        accessExpires: new Date(Date.now() + ACCESS_MS),
      },
    });
    if (!rotated.count) throw fail(401, 'Sign in to continue.');
    setSessionCookies(res, access, next, revealSecret(s.csrf));
    return {};
  }

  @BeforeMfa()
  @Post('logout')
  async logout(@Request() req: Req, @Res({ passthrough: true }) res: Response) {
    await this.db.session.update({ where: { id: req.session.id }, data: { revokedAt: new Date() } });
    clearSessionCookies(res);
    await this.audit.record({ category: 'auth', action: 'logout', username: req.user.username, ip: clientIp(req) });
    return {};
  }

  // ---- Biometrics through WebAuthn: fingerprint or face as the second factor; TOTP remains the fallback ----

  @Post('passkey/register-options')
  async registerOptions(@Request() req: Req) {
    const options = await generateRegistrationOptions({
      rpName: 'GuardedParts',
      rpID: rpID(),
      userName: req.user.username,
      authenticatorSelection: { userVerification: 'required' },
    });
    await this.db.session.update({ where: { id: req.session.id }, data: { challenge: sealSecret(options.challenge) } });
    return options;
  }

  @StepUp()
  @Post('passkey/register')
  async registerPasskey(@Body() body: unknown, @Request() req: Req) {
    const d = parse(passkeyRegSchema, body) as unknown as RegistrationResponseJSON;
    const expectedChallenge = req.session.challenge ? revealSecret(req.session.challenge) : '';
    const v = await verifyRegistrationResponse({
      response: d,
      expectedChallenge,
      expectedOrigin: origin(),
      expectedRPID: rpID(),
      requireUserVerification: true,
    }).catch(() => null);
    if (!v?.verified || !v.registrationInfo) throw fail(400, 'The device could not be registered.');
    const c = v.registrationInfo.credential;
    await this.db.passkey.create({ data: { id: c.id, userId: req.user.id, publicKey: Buffer.from(c.publicKey), counter: c.counter } });
    await this.db.session.update({ where: { id: req.session.id }, data: { challenge: null } });
    await this.audit.record({ category: 'auth', action: 'passkey.added', username: req.user.username, ip: clientIp(req) });
    return {};
  }

  @BeforeMfa()
  @Post('passkey/options')
  async authOptions(@Request() req: Req) {
    const keys = await this.db.passkey.findMany({ where: { userId: req.user.id } });
    if (!keys.length) throw fail(404, 'No fingerprint or face sign-in is set up. Use your authenticator code.');
    const options = await generateAuthenticationOptions({
      rpID: rpID(),
      userVerification: 'required',
      allowCredentials: keys.map((k) => ({ id: k.id })),
    });
    await this.db.session.update({ where: { id: req.session.id }, data: { challenge: sealSecret(options.challenge) } });
    return options;
  }

  @BeforeMfa()
  @Post('passkey/verify')
  async authVerify(@Body() body: unknown, @Request() req: Req, @Res({ passthrough: true }) res: Response) {
    const d = parse(passkeyAuthSchema, body);
    await this.limiter.hit(`mfa:${req.user.id}`, 10, 15 * 60_000);
    const k = await this.db.passkey.findFirst({ where: { id: d.id, userId: req.user.id } });
    const expectedChallenge = req.session.challenge ? revealSecret(req.session.challenge) : '';
    const v =
      k &&
      (await verifyAuthenticationResponse({
        response: d as unknown as AuthenticationResponseJSON,
        expectedChallenge,
        expectedOrigin: origin(),
        expectedRPID: rpID(),
        credential: { id: k.id, publicKey: new Uint8Array(k.publicKey), counter: k.counter },
        requireUserVerification: true,
      }).catch(() => null));
    const matched = !!k && !!v && v.verified;
    if (!(await this.attempt(req.user, clientIp(req), 'login.passkey', true, async () => matched)) || !k || !v) {
      throw fail(401, 'That did not match. Use your authenticator code.', 'BAD_CODE');
    }
    await this.db.passkey.update({ where: { id: k.id }, data: { counter: v.authenticationInfo.newCounter } });
    await this.db.session.update({ where: { id: req.session.id }, data: { challenge: null } });
    await this.completeMfa(req, res, 'passkey');
    return {};
  }
}

@Controller('account')
export class AccountController {
  constructor(
    private db: Db,
    private audit: Audit,
    private sessions: Sessions,
    private mail: Mailer,
    private limiter: RateLimiter,
  ) {}

  @Get()
  async me(@Request() req: Req) {
    const [sessions, passkeys, codesLeft] = await Promise.all([
      this.db.session.findMany({
        where: {
          userId: req.user.id,
          revokedAt: null,
          mfaDone: true,
          expiresAt: { gt: new Date() },
          lastSeenAt: { gt: new Date(Date.now() - 15 * 60_000) },
        },
        select: { id: true, ip: true, userAgent: true, createdAt: true, lastSeenAt: true },
      }),
      this.db.passkey.findMany({ where: { userId: req.user.id }, select: { id: true, createdAt: true } }),
      this.db.backupCode.count({ where: { userId: req.user.id, usedAt: null } }),
    ]);
    return {
      user: publicUser(req.user),
      sessions: sessions.map((s) => ({ ...s, userAgent: reveal(s.userAgent) })),
      passkeys,
      codesLeft,
      currentSession: req.session.id,
    };
  }

  /** Email and username are identity data and are changed by an administrator. */
  @Put('profile')
  async profile(@Body() body: unknown, @Request() req: Req) {
    const d = parse(z.object({ fullName }).strict(), body);
    await this.db.user.update({ where: { id: req.user.id }, data: { fullName: sealName(d.fullName) } });
    await this.audit.record({ category: 'data', action: 'profile.updated', username: req.user.username, ip: clientIp(req), detail: d });
    return {};
  }

  @StepUp()
  @Put('password')
  async changePassword(@Body() body: unknown, @Request() req: Req) {
    const d = parse(z.object({ current: password, next: password }).strict(), body);
    const u = req.user;
    await this.limiter.hit(`password:${u.id}`, 5, 15 * 60_000, false);
    await this.limiter.hit(`password-try:${u.id}`, 30, 15 * 60_000);
    if (!(await verifyPassword(u.passwordHash, d.current))) {
      await this.limiter.hit(`password:${u.id}`, 5, 15 * 60_000);
      throw fail(400, 'Current password is wrong.');
    }
    await assertGoodPassword(d.next, [u.username, reveal(u.email).split('@')[0], ...reveal(u.fullName).split(' ')]);
    await this.db.user.update({ where: { id: u.id }, data: { passwordHash: await hashPassword(d.next) } });
    await this.sessions.revokeAll(u.id, req.session.id);
    await this.audit.record({ category: 'auth', action: 'password.changed', username: u.username, ip: clientIp(req) });
    await this.mail.send(
      reveal(u.email),
      'Your GuardedParts password changed',
      'If this was not you, reset your password and tell an administrator.',
    );
    return {};
  }

  @Delete('sessions/:id')
  async endSession(@Param('id') id: string, @Request() req: Req) {
    await this.db.session.updateMany({ where: { id, userId: req.user.id }, data: { revokedAt: new Date() } });
    await this.audit.record({ category: 'auth', action: 'session.revoked', username: req.user.username, ip: clientIp(req) });
    return {};
  }

  @StepUp()
  @Delete('passkeys/:id')
  async removePasskey(@Param('id') id: string, @Request() req: Req) {
    const cleanId = parse(b64u, id);
    const res = await this.db.passkey.deleteMany({ where: { id: cleanId, userId: req.user.id } });
    if (!res.count) throw fail(404, 'Passkey not found.');
    await this.audit.record({
      category: 'auth',
      action: 'passkey.removed',
      username: req.user.username,
      ip: clientIp(req),
      detail: { passkeyId: cleanId.slice(0, 12) },
    });
    return {};
  }
}
