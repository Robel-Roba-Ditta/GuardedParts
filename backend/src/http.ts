import {
  ArgumentsHost,
  CanActivate,
  Catch,
  ExceptionFilter,
  ExecutionContext,
  HttpException,
  Injectable,
  Logger,
  SetMetadata,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Session, User } from '@prisma/client';
import type { Request, Response } from 'express';
import { z } from 'zod';
import { randomToken, revealSecret, safeEqual, sealName, sealSecret, sha256 } from './crypto';
import { Audit, Db, pushToLoki } from './core';
import { Permission, can } from './policy';

export type Req = Request & { user: User; session: Session };

const IDLE_MS = 15 * 60_000;
export const ACCESS_MS = 10 * 60_000;
const ABSOLUTE_MS = 8 * 3_600_000;
const STEP_UP_MS = 5 * 60_000;

/** Route metadata. Every route needs a session with MFA unless it says otherwise. */
export const Public = () => SetMetadata('public', true);
export const BeforeMfa = () => SetMetadata('beforeMfa', true);
export const Allow = (p: Permission) => SetMetadata('permission', p);
/** Requires an authenticator code entered within the last five minutes. */
export const StepUp = () => SetMetadata('stepUp', true);

export const fail = (status: number, message: string, code?: string) => new HttpException({ message, code }, status);

export function parse<T extends z.ZodTypeAny>(schema: T, value: unknown): z.infer<T> {
  const r = schema.safeParse(value);
  if (r.success) return r.data;
  const first = r.error.issues[0];
  throw fail(400, `${first.path.join('.') || 'Input'}: ${first.message}`);
}

export const idParam = (v: string) => parse(z.coerce.number().int().positive(), v);

export function normalizeIp(raw: string): string {
  return raw
    .trim()
    .replace(/^::ffff:/i, '')
    .slice(0, 64);
}

function ipv4Int(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}

export function isIpInCidrs(rawIp: string, cidrs: string[]): boolean {
  const ip = normalizeIp(rawIp);
  const target = ipv4Int(ip);
  for (const entry of cidrs) {
    const [base, prefixStr] = entry.split('/');
    const b = normalizeIp(base);
    if (prefixStr === undefined) {
      if (ip === b) return true;
      continue;
    }
    const prefix = Number(prefixStr);
    const baseInt = ipv4Int(b);
    if (target === null || baseInt === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) continue;
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    if ((target & mask) === (baseInt & mask)) return true;
  }
  return false;
}

export const clientIp = (req: Request) => normalizeIp(req.ip ?? '');

@Injectable()
export class RateLimiter {
  constructor(private db: Db) {}

  /**
   * Stored in the database so the limit holds across application instances. Sensitive buckets are
   * counted and recorded under a lock, so parallel requests cannot all slip under the limit. The
   * broad per-address bucket is deliberately approximate: it is on every request.
   */
  async hit(bucket: string, max: number, windowMs: number, record = true) {
    const count = async (db: Pick<Db, 'rateHit'>) => {
      const since = new Date(Date.now() - windowMs);
      const where = { key: bucket, at: { gt: since } };
      if ((await db.rateHit.count({ where })) >= max) {
        const oldest = await db.rateHit.findFirst({ where, orderBy: { at: 'asc' } });
        const minutes = Math.max(1, Math.ceil(((oldest?.at.getTime() ?? Date.now()) + windowMs - Date.now()) / 60_000));
        throw fail(429, `Too many attempts. Try again in ${minutes} minute${minutes === 1 ? '' : 's'}.`);
      }
      if (record) await db.rateHit.create({ data: { key: bucket } });
    };
    if (bucket.startsWith('api:') || !record) return count(this.db);
    await this.db.$transaction(
      async (tx) => {
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(1003, hashtext(${bucket}))`;
        await count(tx);
      },
      { maxWait: 10_000, timeout: 10_000 },
    );
  }
}

const COOKIE = { httpOnly: true, secure: true, sameSite: 'strict' as const };

export function setSessionCookies(res: Response, access: string, refresh: string, csrf: string) {
  res.cookie('__Host-access', access, { ...COOKIE, path: '/', maxAge: ACCESS_MS });
  res.cookie('__Secure-refresh', refresh, { ...COOKIE, path: '/api/auth', maxAge: ABSOLUTE_MS });
  // Readable by the page on purpose: it is echoed back in the X-CSRF-Token header.
  res.cookie('__Host-csrf', csrf, { ...COOKIE, httpOnly: false, path: '/', maxAge: ABSOLUTE_MS });
}

export function clearSessionCookies(res: Response) {
  res.clearCookie('__Host-access', { ...COOKIE, path: '/' });
  res.clearCookie('__Secure-refresh', { ...COOKIE, path: '/api/auth' });
  res.clearCookie('__Host-csrf', { ...COOKIE, httpOnly: false, path: '/' });
}

@Injectable()
export class Sessions {
  constructor(private db: Db) {}

  /** A fresh identifier is issued at every privilege change, which prevents session fixation. */
  async start(res: Response, req: Request, userId: number, mfaDone: boolean, freshCode = false) {
    const access = randomToken();
    const refresh = randomToken();
    const csrf = randomToken();
    await this.db.session.create({
      data: {
        userId,
        mfaDone,
        csrf: sealSecret(csrf),
        mfaAt: freshCode ? new Date() : null,
        accessHash: sha256(access),
        refreshHash: sha256(refresh),
        ip: clientIp(req),
        userAgent: sealName(String(req.headers['user-agent'] ?? '').slice(0, 200)),
        accessExpires: new Date(Date.now() + ACCESS_MS),
        expiresAt: new Date(Date.now() + ABSOLUTE_MS),
      },
    });
    setSessionCookies(res, access, refresh, csrf);
  }

  revokeAll(userId: number, exceptId?: string) {
    return this.db.session.updateMany({
      where: { userId, revokedAt: null, id: exceptId ? { not: exceptId } : undefined },
      data: { revokedAt: new Date() },
    });
  }
}

@Injectable()
export class Guard implements CanActivate {
  constructor(
    private reflector: Reflector,
    private db: Db,
    private audit: Audit,
    private limiter: RateLimiter,
  ) {}

  async canActivate(ctx: ExecutionContext) {
    const req = ctx.switchToHttp().getRequest<Req>();
    const meta = <T>(k: string) => this.reflector.getAllAndOverride<T>(k, [ctx.getHandler(), ctx.getClass()]);
    const unsafe = !['GET', 'HEAD', 'OPTIONS'].includes(req.method);

    await this.limiter.hit(`api:${clientIp(req)}`, 600, 60_000);
    if (unsafe && req.headers.origin && req.headers.origin !== process.env.APP_ORIGIN) throw fail(403, 'Request origin is not allowed.');
    if (meta<boolean>('public')) return true;

    const token = req.cookies?.['__Host-access'];
    const session = token ? await this.db.session.findUnique({ where: { accessHash: sha256(token) }, include: { user: true } }) : null;
    const now = Date.now();
    if (!session || session.revokedAt || !session.user.active || session.expiresAt.getTime() < now) throw fail(401, 'Sign in to continue.');
    if (now - session.lastSeenAt.getTime() > IDLE_MS) {
      await this.db.session.update({ where: { id: session.id }, data: { revokedAt: new Date() } });
      throw fail(401, 'You were signed out after 15 minutes without activity.', 'IDLE');
    }
    if (session.accessExpires.getTime() < now) throw fail(401, 'Session needs refreshing.', 'REFRESH');
    if (unsafe && !safeEqual(String(req.headers['x-csrf-token'] ?? ''), revealSecret(session.csrf)))
      throw fail(403, 'Security token missing or wrong.');
    if (!session.mfaDone && !meta<boolean>('beforeMfa')) throw fail(401, 'Finish two-step sign-in.', 'MFA');

    req.user = session.user;
    req.session = session;
    await this.db.session.update({ where: { id: session.id }, data: { lastSeenAt: new Date() } });

    const permission = meta<Permission>('permission');
    if (permission && !can(session.user.role, permission)) {
      const where = `${req.method} ${req.path}`;
      await this.audit.record({
        category: 'access',
        action: 'authorization',
        result: 'denied',
        username: session.user.username,
        ip: clientIp(req),
        detail: { permission, where },
      });
      const denials = await this.db.rateHit.count({
        where: { key: `deny:${session.userId}`, at: { gt: new Date(now - 600_000) } },
      });
      await this.db.rateHit.create({ data: { key: `deny:${session.userId}` } });
      if (denials >= 4) await this.audit.alert('unusual-access', 'high', `${session.user.username} was denied access repeatedly.`);
      throw fail(403, 'Your role does not allow this.');
    }
    if (permission)
      await this.audit.record({
        category: 'access',
        action: 'authorization',
        username: session.user.username,
        ip: clientIp(req),
        detail: { permission, where: `${req.method} ${req.path}` },
      });
    if (meta<boolean>('stepUp') && (!session.mfaAt || now - session.mfaAt.getTime() > STEP_UP_MS))
      throw fail(403, 'Enter a fresh authenticator code to continue.', 'STEP_UP');
    return true;
  }
}

/** Users get a short generic message; the detail stays in the server log and the audit trail. */
@Catch()
export class ErrorFilter implements ExceptionFilter {
  private log = new Logger('Errors');
  constructor(private audit: Audit) {}

  catch(err: unknown, host: ArgumentsHost) {
    const res = host.switchToHttp().getResponse<Response>();
    const req = host.switchToHttp().getRequest<Req>();
    // body-parser and upload errors carry their own 4xx status
    const raw = (err as { status?: number }).status ?? ((err as { code?: string }).code === 'LIMIT_FILE_SIZE' ? 413 : 500);
    const status = err instanceof HttpException ? err.getStatus() : raw >= 400 && raw < 500 ? raw : 500;
    // deliberate responses (including 503) keep their message; unexpected errors never do
    if (err instanceof HttpException && status !== 500) {
      const body = err.getResponse();
      res.status(status).json(typeof body === 'string' ? { message: body } : body);
      return;
    }
    if (status < 500) {
      res.status(status).json({ message: status === 413 ? 'That is too large.' : 'The request could not be read.' });
      return;
    }
    const reference = randomToken(6);
    this.log.error(`${reference} ${(err as Error).stack ?? err}`);
    void pushToLoki(process.env.LOKI_URL, 'guardedparts-api', 'api', [
      {
        at: new Date(),
        labels: { category: 'system', result: 'failed', level: 'error' },
        payload: {
          at: new Date().toISOString(),
          action: 'service.failure',
          reference,
          method: req.method,
          path: req.path,
          message: String((err as Error).message),
        },
      },
    ]).catch(() => undefined);
    void this.audit
      .record({
        category: 'system',
        action: 'service.failure',
        result: 'failed',
        username: req.user?.username,
        detail: { reference, message: String((err as Error).message) },
      })
      .catch(() => undefined);
    res.status(500).json({ message: `Something went wrong. Quote reference ${reference} to support.` });
  }
}
