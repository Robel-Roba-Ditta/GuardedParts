import { Body, Controller, Get, Param, Post, Query, Req as Request } from '@nestjs/common';
import { z } from 'zod';
import { Audit, Db, Mailer, auditFields } from './core';
import { decryptText, firstBroken, hmac, key, randomToken, reveal, sha256 } from './crypto';
import { Allow, Req, Sessions, StepUp, clientIp, fail, idParam, parse } from './http';
import { PRIVILEGED, can, roleDecisionError } from './policy';

const role = z.enum(['TECHNICIAN', 'STOREKEEPER', 'MANAGER', 'ADMIN', 'AUDITOR']);

@Controller()
export class AdminController {
  constructor(
    private db: Db,
    private audit: Audit,
    private sessions: Sessions,
    private mail: Mailer,
  ) {}

  private log(req: Req, action: string, detail: unknown) {
    return this.audit.record({ category: 'admin', action, username: req.user.username, ip: clientIp(req), detail });
  }

  @Allow('users.read')
  @Get('users')
  async users() {
    const rows = await this.db.user.findMany({
      orderBy: { username: 'asc' },
      select: {
        id: true,
        username: true,
        fullName: true,
        email: true,
        role: true,
        active: true,
        totpEnabled: true,
        lockedUntil: true,
        lastLoginAt: true,
        roleReviewedAt: true,
        createdAt: true,
      },
    });
    const now = Date.now();
    const days = (d: Date) => (now - d.getTime()) / 86_400_000;
    return rows.map((u) => ({
      ...u,
      fullName: reveal(u.fullName),
      email: reveal(u.email),
      reviewDue: days(u.roleReviewedAt) > 90,
      stale: u.active && days(u.lastLoginAt ?? u.createdAt) > 90,
    }));
  }

  @Allow('users.manage')
  @StepUp()
  @Post('users/:id/unlock')
  async unlock(@Param('id') id: string, @Request() req: Req) {
    const u = await this.db.user.update({ where: { id: idParam(id) }, data: { lockedUntil: null, failedLogins: 0 } });
    await this.log(req, 'user.unlocked', { user: u.username });
    return {};
  }

  @Allow('users.manage')
  @StepUp()
  @Post('users/:id/active')
  async setActive(@Param('id') id: string, @Body() body: unknown, @Request() req: Req) {
    const { active } = parse(z.object({ active: z.boolean() }).strict(), body);
    if (idParam(id) === req.user.id) throw fail(403, 'You cannot disable your own account.');
    const target = await this.db.user.findUnique({ where: { id: idParam(id) } });
    if (!target) throw fail(404, 'User not found.');
    // Otherwise an administrator could switch off the people who watch administrators.
    if (!active && target.role === 'AUDITOR') {
      await this.audit.record({
        category: 'access',
        action: 'user.disable-auditor',
        result: 'denied',
        username: req.user.username,
        ip: clientIp(req),
        detail: { user: target.username },
      });
      throw fail(403, 'A Security Auditor cannot be disabled. Another auditor has to remove the role first.');
    }
    const u = await this.db.user.update({ where: { id: target.id }, data: { active } });
    if (!active && PRIVILEGED.includes(u.role))
      await this.audit.alert('privileged-disabled', 'high', `${u.username} (${u.role}) was disabled by ${req.user.username}.`);
    if (!active) await this.sessions.revokeAll(u.id);
    await this.log(req, active ? 'user.enabled' : 'user.disabled', { user: u.username });
    return {};
  }

  /** Secure deletion: personal data is erased, the account id stays so history remains attributable. */
  @Allow('users.manage')
  @StepUp()
  @Post('users/:id/erase')
  async erase(@Param('id') id: string, @Request() req: Req) {
    const userId = idParam(id);
    const u = await this.db.user.findUnique({ where: { id: userId } });
    if (!u || u.active) throw fail(409, 'Disable the account before erasing it.');
    await this.db.$transaction([
      // The old name cannot be taken again, so its history is never attributed to someone new.
      this.db.retiredName.upsert({ where: { hash: hmac(u.username) }, create: { hash: hmac(u.username) }, update: {} }),
      this.db.session.deleteMany({ where: { userId } }),
      this.db.emailToken.deleteMany({ where: { userId } }),
      this.db.backupCode.deleteMany({ where: { userId } }),
      this.db.passkey.deleteMany({ where: { userId } }),
      this.db.user.update({
        where: { id: userId },
        data: {
          fullName: 'Erased user',
          email: `erased-${userId}@invalid`,
          username: `erased-${userId}`,
          passwordHash: '!',
          totpSecret: null,
          totpEnabled: false,
        },
      }),
    ]);
    await this.log(req, 'user.erased', { userId, was: u.username });
    return {};
  }

  @Get('role-requests')
  async roleRequests(@Request() req: Req) {
    const all = can(req.user.role, 'role.decide');
    const rows = await this.db.roleRequest.findMany({
      where: all ? {} : { OR: [{ userId: req.user.id }, { requesterId: req.user.id }] },
      orderBy: { id: 'desc' },
      take: 100,
    });
    const names = new Map((await this.db.user.findMany()).map((u) => [u.id, reveal(u.fullName)]));
    return rows.map((r) => ({
      ...r,
      user: names.get(r.userId),
      requester: names.get(r.requesterId),
      decider: r.deciderId ? names.get(r.deciderId) : null,
      canDecide: r.status === 'PENDING' && !roleDecisionError(req.user, r),
    }));
  }

  /** Anyone may ask for a role for themselves; administrators may also file one for another user (including revocation). */
  @StepUp()
  @Post('role-requests')
  async requestRole(@Body() body: unknown, @Request() req: Req) {
    const d = parse(
      z.object({ userId: z.number().int().positive().optional(), toRole: role, reason: z.string().trim().min(10).max(300) }).strict(),
      body,
    );
    const userId = d.userId ?? req.user.id;
    if (userId !== req.user.id && !can(req.user.role, 'users.manage'))
      throw fail(403, 'Only an administrator can request for someone else.');
    const target = await this.db.user.findUnique({ where: { id: userId } });
    if (!target) throw fail(404, 'User not found.');
    if (target.role === d.toRole) throw fail(409, 'The user already has that role.');
    if (await this.db.roleRequest.findFirst({ where: { userId, status: 'PENDING' } }))
      throw fail(409, 'A request for this user is already waiting.');
    await this.db.roleRequest
      .create({ data: { userId, requesterId: req.user.id, fromRole: target.role, toRole: d.toRole, reason: d.reason } })
      // A unique index allows one waiting request per user, even for two filed at the same instant.
      .catch((e) => {
        throw e.code === 'P2002' ? fail(409, 'A request for this user is already waiting.') : e;
      });
    await this.log(req, 'role.requested', { user: target.username, from: target.role, to: d.toRole, reason: d.reason });
    return {};
  }

  @Allow('role.decide')
  @StepUp()
  @Post('role-requests/:id/decision')
  async decide(@Param('id') id: string, @Body() body: unknown, @Request() req: Req) {
    const d = parse(z.object({ approve: z.boolean(), note: z.string().trim().max(300).default('') }).strict(), body);
    const r = await this.db.roleRequest.findUnique({ where: { id: idParam(id) } });
    if (!r || r.status !== 'PENDING') throw fail(409, 'This request is already decided.');
    const problem = roleDecisionError(req.user, r);
    if (problem) {
      await this.audit.record({
        category: 'access',
        action: 'role.decision',
        result: 'denied',
        username: req.user.username,
        ip: clientIp(req),
        detail: { request: r.id, problem },
      });
      throw fail(403, problem);
    }
    await this.db.$transaction(async (tx) => {
      const done = await tx.roleRequest.updateMany({
        where: { id: r.id, status: 'PENDING' },
        data: { status: d.approve ? 'APPROVED' : 'DECLINED', deciderId: req.user.id, decisionNote: d.note, decidedAt: new Date() },
      });
      if (!done.count) throw fail(409, 'This request is already decided.');
      if (!d.approve) return;
      // The decision rules were applied to the role in the request, so it must still be the current one.
      const changed = await tx.user.updateMany({
        where: { id: r.userId, role: r.fromRole },
        data: { role: r.toRole, roleReviewedAt: new Date() },
      });
      if (!changed.count) throw fail(409, 'The role has changed since this was requested. Decline it and file a new request.');
    });
    if (d.approve) {
      const u = await this.db.user.findUniqueOrThrow({ where: { id: r.userId } });
      await this.sessions.revokeAll(u.id);
      if (PRIVILEGED.includes(r.toRole))
        await this.audit.alert('privilege-escalation', 'high', `${u.username} was granted ${r.toRole} by ${req.user.username}.`);
    }
    await this.log(req, d.approve ? 'role.approved' : 'role.declined', { request: r.id, from: r.fromRole, to: r.toRole });
    return {};
  }

  /** Quarterly access review: keep the role, or revoke it back to the least-privileged one. */
  @Allow('role.review')
  @StepUp()
  @Post('access-reviews/:userId')
  async review(@Param('userId') id: string, @Body() body: unknown, @Request() req: Req) {
    const { keep } = parse(z.object({ keep: z.boolean() }).strict(), body);
    const userId = idParam(id);
    if (userId === req.user.id) throw fail(403, 'You cannot review your own access.');
    const before = await this.db.user.findUnique({ where: { id: userId } });
    if (!before) throw fail(404, 'User not found.');
    await this.db.user.update({ where: { id: userId }, data: { roleReviewedAt: new Date(), ...(keep ? {} : { role: 'TECHNICIAN' }) } });
    if (!keep) {
      await this.sessions.revokeAll(userId);
      // A request filed earlier must not hand the revoked access straight back.
      await this.db.roleRequest.updateMany({
        where: { userId, status: 'PENDING' },
        data: { status: 'DECLINED', deciderId: req.user.id, decisionNote: 'Closed by access review', decidedAt: new Date() },
      });
    }
    await this.log(req, keep ? 'access.confirmed' : 'access.revoked', { user: before.username, role: before.role });
    return {};
  }

  @Allow('logs.read')
  @Get('logs')
  async logs(@Query() query: unknown) {
    const q = parse(
      z.object({
        category: z.string().max(20).optional(),
        user: z.string().max(32).optional(),
        page: z.coerce.number().int().min(1).default(1),
      }),
      query,
    );
    const where = { category: q.category || undefined, username: q.user || undefined };
    const [rows, total] = await Promise.all([
      this.db.auditLog.findMany({ where, orderBy: { id: 'desc' }, skip: (q.page - 1) * 50, take: 50 }),
      this.db.auditLog.count({ where }),
    ]);
    return {
      total,
      rows: rows.map(({ hash, prevHash, detail, ...r }) => {
        let plain: string;
        try {
          plain = decryptText(detail, key('LOG_KEY'));
        } catch {
          plain = 'unreadable: entry was altered';
        }
        return { ...r, detail: plain };
      }),
    };
  }

  @Allow('logs.read')
  @Get('logs/verify')
  async verify(@Request() req: Req) {
    const rows = await this.db.auditLog.findMany({ orderBy: { id: 'asc' } });
    const anchor = await this.db.chainAnchor.findUnique({ where: { id: 1 } });
    const broken = firstBroken(rows, auditFields, anchor?.hash ?? '');
    if (broken >= 0) await this.audit.alert('log-tampering', 'critical', `Audit log fails verification at entry ${rows[broken].id}.`);
    await this.log(req, 'logs.verified', { intact: broken < 0 });
    return { intact: broken < 0, checked: rows.length, brokenAt: broken < 0 ? null : rows[broken].id };
  }

  @Allow('alerts.manage')
  @Get('alerts')
  alerts() {
    return this.db.alert.findMany({ orderBy: { id: 'desc' }, take: 100 });
  }

  @Allow('alerts.manage')
  @Post('alerts/:id/acknowledge')
  async acknowledge(@Param('id') id: string, @Request() req: Req) {
    await this.db.alert.updateMany({
      where: { id: idParam(id), acknowledgedAt: null },
      data: { acknowledgedAt: new Date(), acknowledgedBy: req.user.username },
    });
    await this.log(req, 'alert.acknowledged', { id });
    return {};
  }

  /** Simulated phishing: each person gets a unique link; opening it is recorded for follow-up training. */
  @Allow('role.review')
  @StepUp()
  @Post('awareness/campaign')
  async campaign(@Request() req: Req) {
    const people = await this.db.user.findMany({ where: { active: true, emailVerified: true, id: { not: req.user.id } } });
    for (const p of people) {
      const token = randomToken();
      await this.db.emailToken.create({
        data: { userId: p.id, purpose: 'phish', hash: sha256(token), expiresAt: new Date(Date.now() + 30 * 86_400_000) },
      });
      await this.mail.send(
        reveal(p.email),
        'Action required: your account will be suspended today',
        `Your account shows unusual activity. Confirm your password within 2 hours:

${process.env.APP_ORIGIN}/caught#${token}

IT Support Team`,
      );
    }
    await this.log(req, 'awareness.campaign', { recipients: people.length });
    return { sent: people.length };
  }

  @Allow('role.review')
  @Get('awareness')
  async awareness() {
    const [sent, clicked] = await Promise.all([
      this.db.emailToken.count({ where: { purpose: 'phish' } }),
      this.db.emailToken.count({ where: { purpose: 'phish', usedAt: { not: null } } }),
    ]);
    return { sent, clicked };
  }

  /** Daily counts for the security dashboard (last 14 days). */
  @Allow('alerts.manage')
  @Get('security/trends')
  async trends() {
    const rows = await this.db.$queryRaw<{ day: string; failed: number; denied: number; changes: number }[]>`
      SELECT to_char(date_trunc('day', at), 'YYYY-MM-DD') AS day,
             count(*) FILTER (WHERE category = 'auth' AND result <> 'ok')::int AS failed,
             count(*) FILTER (WHERE category = 'access' AND result = 'denied')::int AS denied,
             count(*) FILTER (WHERE category IN ('data', 'admin'))::int AS changes
      FROM "AuditLog" WHERE at > now() - interval '14 days' GROUP BY 1 ORDER BY 1`;
    const open = await this.db.alert.count({ where: { acknowledgedAt: null } });
    return { rows, open };
  }

  @Allow('backups.manage')
  @Get('backups')
  backups() {
    return this.db.backupRun.findMany({ orderBy: { id: 'desc' }, take: 60 });
  }

  /** Queues work for the separate backup worker; the web process has no access to backup storage. */
  @Allow('backups.manage')
  @StepUp()
  @Post('backups')
  async queue(@Body() body: unknown, @Request() req: Req) {
    const { type } = parse(z.object({ type: z.enum(['full', 'incremental', 'restore-test']) }).strict(), body);
    await this.db.backupRun.create({ data: { type, requestedBy: req.user.username } });
    await this.audit.record({ category: 'backup', action: `backup.requested.${type}`, username: req.user.username, ip: clientIp(req) });
    return {};
  }
}
