import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { Prisma, PrismaClient } from '@prisma/client';
import { createHmac } from 'node:crypto';
import nodemailer from 'nodemailer';
import { chainHash, encryptText, key, reveal } from './crypto';

type AlertSeverity = 'medium' | 'high' | 'critical';
const SEVERITY_RANK: Record<AlertSeverity, number> = { medium: 1, high: 2, critical: 3 };

/** Builds nodemailer transport options from environment variables so local Mailpit or production SMTPS/STARTTLS work identically. */
export function buildSmtpConfig(env: NodeJS.ProcessEnv = process.env) {
  const host = env.SMTP_HOST?.trim() || 'localhost';
  const port = Number(env.SMTP_PORT || 1025);
  const secure = env.SMTP_SECURE === 'true';
  const requireTLS = env.SMTP_REQUIRE_TLS === 'true';
  const auth = env.SMTP_USER && env.SMTP_PASS ? { user: env.SMTP_USER, pass: env.SMTP_PASS } : undefined;
  return { host, port, secure, ...(requireTLS ? { requireTLS: true } : {}), ...(auth ? { auth } : {}) };
}

/** Severity-based email and webhook routing for initial alerts and unacknowledged escalations. */
export function routeAlert(severity: AlertSeverity, escalated = false) {
  if (escalated) {
    return {
      roles: (severity === 'critical' ? ['AUDITOR', 'ADMIN'] : ['ADMIN']) as ('AUDITOR' | 'ADMIN')[],
      webhookTier: (severity === 'critical' ? 'all' : 'escalation') as 'primary' | 'escalation' | 'all',
      includeEscalationContacts: true,
    };
  }
  return {
    roles: (severity === 'critical' ? ['AUDITOR', 'ADMIN'] : ['AUDITOR']) as ('AUDITOR' | 'ADMIN')[],
    webhookTier: (severity === 'critical' ? 'all' : 'primary') as 'primary' | 'escalation' | 'all',
    includeEscalationContacts: false,
  };
}

/** Signs and posts a webhook alert payload compatible with generic JSON receivers, Slack, Discord, and Telegram webhooks. */
export async function postAlertWebhook(
  url: string,
  alert: { id?: number; type: string; severity: string; message: string; escalated: boolean; at?: Date },
  env: NodeJS.ProcessEnv = process.env,
) {
  const text = `[${alert.severity.toUpperCase()}${alert.escalated ? ' / ESCALATED' : ''}] GuardedParts (${alert.type}): ${alert.message}`;
  const body = JSON.stringify({
    event: alert.escalated ? 'alert.escalated' : 'alert.created',
    id: alert.id,
    type: alert.type,
    severity: alert.severity,
    message: alert.message,
    escalated: alert.escalated,
    timestamp: (alert.at ?? new Date()).toISOString(),
    text,
    content: text,
    ...(env.ALERT_WEBHOOK_CHAT_ID ? { chat_id: env.ALERT_WEBHOOK_CHAT_ID } : {}),
  });
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (env.ALERT_WEBHOOK_SECRET) {
    headers['x-guardedparts-signature'] = `sha256=${createHmac('sha256', env.ALERT_WEBHOOK_SECRET).update(body).digest('hex')}`;
  }
  const res = await fetch(url, { method: 'POST', headers, body, signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`Webhook HTTP ${res.status}`);
}

interface LokiLogEntry {
  at: Date;
  labels?: Record<string, string>;
  payload: Record<string, unknown>;
}

/** Formats log entries into a Loki HTTP push payload grouped by label set with ascending nanosecond timestamps. */
export function toLokiPayload(job: string, service: string, entries: LokiLogEntry[]) {
  const groups = new Map<string, { stream: Record<string, string>; values: Array<[string, string]> }>();
  const sorted = [...entries].sort((a, b) => a.at.getTime() - b.at.getTime());
  for (const e of sorted) {
    const stream: Record<string, string> = { job, service, ...(e.labels ?? {}) };
    const keyStr = JSON.stringify(Object.entries(stream).sort(([a], [b]) => a.localeCompare(b)));
    let g = groups.get(keyStr);
    if (!g) {
      g = { stream, values: [] };
      groups.set(keyStr, g);
    }
    const ns = (BigInt(e.at.getTime()) * 1_000_000n).toString();
    g.values.push([ns, JSON.stringify(e.payload)]);
  }
  return { streams: [...groups.values()] };
}

/** Non-blocking best-effort push to the internal Loki log aggregation endpoint. */
export async function pushToLoki(lokiUrl: string | undefined, job: string, service: string, entries: LokiLogEntry[]) {
  if (!lokiUrl?.trim() || !entries.length) return;
  const res = await fetch(lokiUrl.trim(), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(toLokiPayload(job, service, entries)),
    signal: AbortSignal.timeout(3000),
  });
  if (!res.ok) throw new Error(`Loki push HTTP ${res.status}`);
}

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
  private from = process.env.SMTP_FROM?.trim() || 'GuardedParts <no-reply@guardedparts.local>';
  private transport = nodemailer.createTransport(buildSmtpConfig());

  async send(to: string, subject: string, text: string) {
    try {
      await this.transport.sendMail({ from: this.from, to, subject, text });
    } catch (e) {
      this.log.error(`Mail delivery failed: ${(e as Error).message}`);
    }
  }
}

interface AuditEvent {
  category: 'auth' | 'access' | 'data' | 'admin' | 'system' | 'backup';
  action: string;
  result?: 'ok' | 'denied' | 'failed';
  username?: string;
  ip?: string;
  detail?: unknown;
}

export const auditFields = (r: {
  at: Date;
  category: string;
  action: string;
  result: string;
  username: string;
  ip: string;
  detail: string;
}) => [r.at.toISOString(), r.category, r.action, r.result, r.username, r.ip, r.detail];

@Injectable()
export class Audit {
  private log = new Logger('Audit');
  constructor(
    private db: Db,
    private mail: Mailer,
  ) {}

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
    if (process.env.LOKI_URL && process.env.LOKI_SHIP_INLINE === 'true') {
      void pushToLoki(process.env.LOKI_URL, 'guardedparts-api', process.env.LOKI_SERVICE || 'api', [
        {
          at: row.at,
          labels: { category: row.category, result: row.result },
          payload: {
            at: row.at.toISOString(),
            category: row.category,
            action: row.action,
            result: row.result,
            username: row.username,
            ip: row.ip,
          },
        },
      ]).catch((err) => this.log.debug?.(`Loki inline push skipped: ${(err as Error).message}`));
    }
  }

  /** Raises an alert and routes notifications by severity. The same open alert is not repeated within an hour. */
  async alert(type: string, severity: AlertSeverity, message: string) {
    const recent = await this.db.alert.findFirst({
      where: { type, message, at: { gt: new Date(Date.now() - 3_600_000) } },
    });
    if (recent) return;
    const created = await this.db.alert.create({ data: { type, severity, message } });
    await this.record({ category: 'system', action: 'security.alert', detail: { id: created.id, type, severity, message } });
    await this.dispatch({ ...created, severity }, false);
  }

  /** Escalates an unacknowledged alert to next-tier responders and external escalation channels. */
  async escalate(alert: { id: number; type: string; severity: string; message: string; at: Date }) {
    const sev = (['medium', 'high', 'critical'].includes(alert.severity) ? alert.severity : 'high') as AlertSeverity;
    await this.dispatch({ ...alert, severity: sev }, true);
    await this.record({
      category: 'system',
      action: 'security.alert.escalated',
      detail: { alertId: alert.id, type: alert.type, severity: sev },
    });
  }

  private async dispatch(alert: { id?: number; type: string; severity: AlertSeverity; message: string; at?: Date }, escalated: boolean) {
    const route = routeAlert(alert.severity, escalated);
    const subject = escalated
      ? `ESCALATION: unacknowledged ${alert.severity} alert (${alert.type})`
      : `[${alert.severity}] GuardedParts alert: ${alert.type}`;
    await this.notify(route.roles, subject, alert.message);
    if (route.includeEscalationContacts && process.env.ALERT_ESCALATION_EMAIL) {
      for (const addr of process.env.ALERT_ESCALATION_EMAIL.split(',')
        .map((s) => s.trim())
        .filter(Boolean)) {
        await this.mail.send(addr, subject, alert.message);
      }
    }
    const minSev = (process.env.ALERT_WEBHOOK_MIN_SEVERITY?.trim() || 'medium') as AlertSeverity;
    const minRank = SEVERITY_RANK[minSev] ?? 1;
    if (!escalated && SEVERITY_RANK[alert.severity] < minRank) return;

    const primaryUrl = process.env.ALERT_WEBHOOK_URL?.trim();
    const escUrl = process.env.ALERT_ESCALATION_WEBHOOK_URL?.trim() || primaryUrl;
    const targets = new Set<string>();
    if ((route.webhookTier === 'primary' || route.webhookTier === 'all') && primaryUrl) targets.add(primaryUrl);
    if ((route.webhookTier === 'escalation' || route.webhookTier === 'all') && escUrl) targets.add(escUrl);
    for (const url of targets) {
      await postAlertWebhook(url, { ...alert, escalated }).catch((e) =>
        this.log.error(`Webhook delivery failed (${url}): ${(e as Error).message}`),
      );
    }
  }

  async notify(roles: ('AUDITOR' | 'ADMIN')[], subject: string, text: string) {
    const people = await this.db.user.findMany({ where: { role: { in: roles }, active: true } });
    for (const p of people) await this.mail.send(reveal(p.email), subject, text);
    this.log.warn(subject);
  }
}
