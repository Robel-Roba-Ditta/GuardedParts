import 'reflect-metadata';
import { Controller, Get, Injectable, Logger, Module, OnApplicationShutdown, OnModuleInit } from '@nestjs/common';
import { APP_FILTER, APP_GUARD, NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import { readFileSync } from 'node:fs';
import { hostname } from 'node:os';
import { AdminController } from './admin';
import { AccountController, AuthController } from './auth';
import { Audit, Db, Mailer } from './core';
import { key, sha256 } from './crypto';
import { ErrorFilter, Guard, Public, RateLimiter, Sessions, isIpInCidrs } from './http';
import { PERMISSIONS } from './policy';
import { StockController } from './stock';

@Controller()
class HealthController {
  constructor(private db: Db) {}

  @Public()
  @Get('health')
  async health() {
    await this.db.$queryRaw`SELECT 1`;
    return { status: 'ok' };
  }
}

/** System events: startup, shutdown and configuration changes. */
@Injectable()
class Lifecycle implements OnModuleInit, OnApplicationShutdown {
  constructor(
    private audit: Audit,
    private db: Db,
  ) {}

  async onModuleInit() {
    await this.db.$connect();
    await this.audit.record({ category: 'system', action: 'startup', detail: { instance: hostname() } });
    // Fingerprint of security-relevant settings (no values are logged).
    const fingerprint = sha256(
      JSON.stringify([
        PERMISSIONS,
        process.env.APP_ORIGIN,
        process.env.CAPTCHA,
        process.env.HIBP,
        process.env.HIBP_FAIL_MODE ?? 'fallback',
        !!process.env.RECAPTCHA_SECRET,
        process.env.RECAPTCHA_MIN_SCORE ?? '0.5',
        process.env.NODE_ENV,
      ]),
    );
    const marker = `config:${fingerprint}`;
    const previous = await this.db.rateHit.findFirst({ where: { key: { startsWith: 'config:' } }, orderBy: { id: 'desc' } });
    if (previous?.key !== marker) {
      await this.db.rateHit.create({ data: { key: marker } });
      if (previous) await this.audit.alert('configuration-change', 'high', `Security configuration changed (${fingerprint.slice(0, 12)}).`);
    }
  }

  async onApplicationShutdown(signal?: string) {
    await this.audit.record({ category: 'system', action: 'shutdown', detail: { instance: hostname(), signal } });
  }
}

@Module({
  controllers: [AuthController, AccountController, StockController, AdminController, HealthController],
  providers: [
    Db,
    Mailer,
    Audit,
    RateLimiter,
    Sessions,
    Lifecycle,
    { provide: APP_GUARD, useClass: Guard },
    { provide: APP_FILTER, useClass: ErrorFilter },
  ],
})
class AppModule {}

async function bootstrap() {
  // Refuse to start with missing or weak configuration.
  for (const k of ['DATA_KEY', 'LOG_KEY', 'HMAC_KEY'] as const) key(k);
  for (const k of ['DATABASE_URL', 'APP_ORIGIN']) if (!process.env[k]) throw new Error(`${k} is required`);

  const dir = process.env.TLS_DIR;
  const httpsOptions = dir
    ? {
        cert: readFileSync(`${dir}/api.crt`),
        key: readFileSync(`${dir}/api.key`),
        ca: readFileSync(`${dir}/ca.crt`),
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.3' as const,
      }
    : undefined;
  const app = await NestFactory.create<NestExpressApplication>(AppModule, { bodyParser: false, httpsOptions });
  app.setGlobalPrefix('api');
  const trustedProxies = (process.env.TRUSTED_API_PROXIES ?? '172.16.0.0/12,10.0.0.0/8,192.168.0.0/16')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  app.set('trust proxy', (ip: string) => isIpInCidrs(ip, trustedProxies));
  app.useBodyParser('json', { limit: '100kb' });
  app.use(cookieParser());
  app.use(
    helmet({
      contentSecurityPolicy: { useDefaults: false, directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] } },
      strictTransportSecurity: { maxAge: 31_536_000, includeSubDomains: true },
      referrerPolicy: { policy: 'no-referrer' },
      frameguard: { action: 'deny' },
    }),
  );
  app.use((_req: unknown, res: { setHeader(k: string, v: string): void }, next: () => void) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });
  app.enableShutdownHooks();
  await app.listen(Number(process.env.PORT ?? 3000));
  new Logger('GuardedParts').log(`API ready on ${hostname()}`);
}

void bootstrap();
