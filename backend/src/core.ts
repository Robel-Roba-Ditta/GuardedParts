import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { Prisma, PrismaClient } from '@prisma/client';
import nodemailer from 'nodemailer';
import { chainHash, encryptText, key, reveal } from './crypto';

@Injectable()
export class Db extends PrismaClient implements OnModuleInit {
  async onModuleInit() {
    await this.$connect();
  }

  /** Serialises writers of one hash chain across all application instances. */
  locked<T>(lockId: number, fn: (tx: Prisma.TransactionClient) => Promise<T>) {
    return this.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(${lockId})`;
      return fn(tx);
    });
  }
}

@Injectable()
export class Mailer {
  private log = new Logger('Mailer');
  private transport = nodemailer.createTransport({
    host: process.env.SMTP_HOST ?? 'localhost',
    port: Number(process.env.SMTP_PORT ?? 1025),
    secure: false,
  });

  async send(to: string, subject: string, text: string) {
    try {
      await this.transport.sendMail({ from: 'GuardedParts <no-reply@guardedparts.local>', to, subject, text });
    } catch (e) {
      this.log.error(`Mail delivery failed: ${(e as Error).message}`);
    }
  }
}

export interface AuditEvent {
  category: 'auth' | 'access' | 'data' | 'admin' | 'system' | 'backup';
  action: string;
  result?: 'ok' | 'denied' | 'failed';
  username?: string;
  ip?: string;
  detail?: unknown;
}

export const auditFields = (r: {
  at: Date; category: string; action: string; result: string; username: string; ip: string; detail: string;
}) => [r.at.toISOString(), r.category, r.action, r.result, r.username, r.ip, r.detail];

@Injectable()
export class Audit {
  private log = new Logger('Audit');
  constructor(private db: Db, private mail: Mailer) {}

  async record(e: AuditEvent) {
    const row = {
      at: new Date(),
      category: e.category,
      action: e.action,
      result: e.result ?? 'ok',
      username: e.username ?? 'system',
      ip: e.ip ?? '',
      detail: encryptText(JSON.stringify(e.detail ?? {}), key('LOG_KEY')),
    };
    await this.db.locked(1001, async (tx) => {
      const last = await tx.auditLog.findFirst({ orderBy: { id: 'desc' } });
      const anchor = last ? null : await tx.chainAnchor.findUnique({ where: { id: 1 } });
      const prevHash = last?.hash ?? anchor?.hash ?? '';
      await tx.auditLog.create({ data: { ...row, prevHash, hash: chainHash(prevHash, auditFields(row)) } });
    });
  }

  /** Raises an alert and mails the responsible roles. The same open alert is not repeated within an hour. */
  async alert(type: string, severity: 'high' | 'critical' | 'medium', message: string) {
    const recent = await this.db.alert.findFirst({
      where: { type, message, at: { gt: new Date(Date.now() - 3_600_000) } },
    });
    if (recent) return;
    await this.db.alert.create({ data: { type, severity, message } });
    await this.record({ category: 'system', action: 'security.alert', detail: { type, severity, message } });
    await this.notify(['AUDITOR'], `[${severity}] GuardedParts alert: ${type}`, message);
  }

  async notify(roles: ('AUDITOR' | 'ADMIN')[], subject: string, text: string) {
    const people = await this.db.user.findMany({ where: { role: { in: roles }, active: true } });
    for (const p of people) await this.mail.send(reveal(p.email), subject, text);
    this.log.warn(subject);
  }
}
