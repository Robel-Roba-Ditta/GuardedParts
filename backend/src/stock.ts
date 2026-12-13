import { Body, Controller, Get, Param, Post, Put, Query, Req as Request, Res, UploadedFile, UseInterceptors } from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import type { Kind, Prisma, User } from '@prisma/client';
import type { Response } from 'express';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { z } from 'zod';
import { Audit, Db } from './core';
import { chainHash, decrypt, encrypt, firstBroken, key, reveal } from './crypto';
import { Allow, Req, clientIp, fail, idParam, parse } from './http';

const text = (max: number) => z.string().trim().min(1).max(max);
const qty = z.number().int().positive().max(100_000);
const partSchema = z
  .object({
    partNumber: z.string().regex(/^[A-Z0-9-]{3,30}$/, 'use capital letters, digits and dashes'),
    name: text(100),
    category: text(50),
    unit: text(20),
    price: z.number().nonnegative().max(99_999_999),
    location: z.string().regex(/^[A-Z]-\d{2}-\d$/, 'use the shelf format A-03-2'),
    reorderLevel: z.number().int().min(0).max(100_000),
    supplier: z.string().trim().max(80),
  })
  .strict();

export const entryFields = (e: {
  partId: number;
  kind: string;
  delta: number;
  balance: number;
  note: string;
  reference: string;
  userId: number;
  username: string;
  at: Date;
}) => [e.partId, e.kind, e.delta, e.balance, e.note, e.reference, e.userId, e.username, e.at.toISOString()];

/** The only way stock changes: one locked transaction that appends a sealed ledger entry. */
export async function move(
  tx: Prisma.TransactionClient,
  user: User,
  partId: number,
  kind: Kind,
  delta: number,
  note: string,
  reference: string,
) {
  const part = await tx.part.findUnique({ where: { id: partId } });
  if (!part || part.archived) throw fail(404, 'Part not found.');
  const balance = part.stock + delta;
  if (balance < 0) throw fail(409, `Only ${part.stock} in stock.`);
  const last = await tx.stockEntry.findFirst({ orderBy: { id: 'desc' } });
  const row = { partId, kind, delta, balance, note, reference, userId: user.id, username: user.username, at: new Date() };
  const prevHash = last?.hash ?? '';
  await tx.part.update({ where: { id: partId }, data: { stock: balance } });
  return tx.stockEntry.create({ data: { ...row, prevHash, hash: chainHash(prevHash, entryFields(row)) } });
}

const STOCK_LOCK = 1002;
const uploadDir = () => process.env.UPLOAD_DIR ?? 'uploads';

/** Allow-list by content, not by the name or type the browser claims. */
export function sniff(b: Buffer): { mime: string; ext: string } | null {
  if (b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return { mime: 'image/png', ext: 'png' };
  if (b.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))) return { mime: 'image/jpeg', ext: 'jpg' };
  if (b.subarray(0, 5).toString() === '%PDF-') return { mime: 'application/pdf', ext: 'pdf' };
  return null;
}

/** Stops spreadsheet programs from treating a cell as a formula. */
export const csvCell = (v: unknown) => {
  const s = String(v ?? '');
  return `"${(/^[=+\-@\t\r]/.test(s) && !/^-\d+$/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`;
};

@Controller()
export class StockController {
  constructor(
    private db: Db,
    private audit: Audit,
  ) {}

  private log(req: Req, action: string, detail: unknown) {
    return this.audit.record({ category: 'data', action, username: req.user.username, ip: clientIp(req), detail });
  }

  private async names() {
    const users = await this.db.user.findMany({ select: { id: true, fullName: true } });
    return new Map(users.map((u) => [u.id, reveal(u.fullName)]));
  }

  @Allow('parts.read')
  @Get('parts')
  parts() {
    return this.db.part.findMany({ where: { archived: false }, include: { supplier: true }, orderBy: { location: 'asc' } });
  }

  @Allow('parts.read')
  @Get('parts/:id')
  async part(@Param('id') id: string) {
    const part = await this.db.part.findUnique({ where: { id: idParam(id) }, include: { supplier: true } });
    if (!part) throw fail(404, 'Part not found.');
    // The chain spans all parts, so verification reads the whole ledger.
    const all = await this.db.stockEntry.findMany({ orderBy: { id: 'asc' } });
    const broken = firstBroken(all, entryFields);
    if (broken >= 0)
      await this.audit.alert('ledger-tampering', 'critical', `Stock ledger fails verification from entry ${all[broken].id}.`);
    const last = all.filter((e) => e.partId === part.id).pop();
    if (part.stock !== (last?.balance ?? 0))
      await this.audit.alert('ledger-tampering', 'critical', `Stock figure of ${part.partNumber} does not match its ledger.`);
    const entries = all
      .map((e, i) => ({ ...e, verified: broken < 0 || i < broken }))
      .filter((e) => e.partId === part.id)
      .reverse()
      .map(({ hash, prevHash, ...e }) => e);
    return { part, entries };
  }

  private async partData(body: unknown) {
    const { supplier, ...d } = parse(partSchema, body);
    const s = supplier ? await this.db.supplier.upsert({ where: { name: supplier }, create: { name: supplier }, update: {} }) : null;
    return { ...d, supplierId: s?.id ?? null };
  }

  @Allow('parts.write')
  @Post('parts')
  async create(@Body() body: unknown, @Request() req: Req) {
    const data = await this.partData(body);
    if (await this.db.part.findUnique({ where: { partNumber: data.partNumber } })) throw fail(409, 'That part number exists.');
    const part = await this.db.part.create({ data });
    await this.log(req, 'part.created', data);
    return { id: part.id };
  }

  @Allow('parts.write')
  @Put('parts/:id')
  async update(@Param('id') id: string, @Body() body: unknown, @Request() req: Req) {
    const data = await this.partData(body);
    const before = await this.db.part.findUnique({ where: { id: idParam(id) } });
    if (!before) throw fail(404, 'Part not found.');
    const other = await this.db.part.findUnique({ where: { partNumber: data.partNumber } });
    if (other && other.id !== before.id) throw fail(409, 'That part number exists.');
    await this.db.part.update({ where: { id: before.id }, data });
    await this.log(req, 'part.updated', { before, after: data });
    return {};
  }

  @Allow('parts.write')
  @Post('parts/:id/file')
  @UseInterceptors(FileInterceptor('file', { limits: { fileSize: 2 * 1024 * 1024, files: 1 } }))
  async upload(@Param('id') id: string, @UploadedFile() file: Express.Multer.File, @Request() req: Req) {
    const type = file && sniff(file.buffer);
    if (!type) throw fail(400, 'Upload a PNG, JPEG or PDF file up to 2 MB.');
    const part = await this.db.part.findUnique({ where: { id: idParam(id) } });
    if (!part) throw fail(404, 'Part not found.');
    await mkdir(uploadDir(), { recursive: true });
    // Server-chosen name; encrypted at rest.
    await writeFile(join(uploadDir(), `part-${part.id}.bin`), encrypt(file.buffer, key('DATA_KEY')));
    await this.db.part.update({ where: { id: part.id }, data: { fileName: `${part.partNumber}.${type.ext}`, fileMime: type.mime } });
    await this.log(req, 'part.file', { part: part.partNumber, size: file.size });
    return {};
  }

  @Allow('parts.read')
  @Get('parts/:id/file')
  async download(@Param('id') id: string, @Request() req: Req, @Res() res: Response) {
    const part = await this.db.part.findUnique({ where: { id: idParam(id) } });
    if (!part?.fileName) throw fail(404, 'No file for this part.');
    const data = decrypt(await readFile(join(uploadDir(), `part-${part.id}.bin`)), key('DATA_KEY'));
    await this.log(req, 'part.file.read', { part: part.partNumber });
    res.set({ 'Content-Type': part.fileMime!, 'Content-Disposition': `attachment; filename="${part.fileName}"` }).send(data);
  }

  @Allow('stock.move')
  @Post('parts/:id/movements')
  async movement(@Param('id') id: string, @Body() body: unknown, @Request() req: Req) {
    const d = parse(
      z.object({ kind: z.enum(['RECEIVE', 'RETURN']), quantity: qty, note: text(200), reference: z.string().trim().max(30) }).strict(),
      body,
    );
    await this.db.locked(STOCK_LOCK, (tx) => move(tx, req.user, idParam(id), d.kind, d.quantity, d.note, d.reference));
    await this.log(req, `stock.${d.kind.toLowerCase()}`, { partId: id, ...d });
    return {};
  }

  // ---- Part requests: technician asks, manager approves, storekeeper issues ----

  @Allow('requests.read')
  @Get('requests')
  async requests(@Request() req: Req) {
    const role = req.user.role;
    const rows = await this.db.partRequest.findMany({
      where: role === 'TECHNICIAN' ? { requesterId: req.user.id } : {},
      orderBy: { id: 'desc' },
      take: 200,
    });
    const parts = new Map((await this.db.part.findMany()).map((p) => [p.id, p]));
    const names = await this.names();
    return rows.map((r) => ({ ...r, part: parts.get(r.partId), requester: names.get(r.requesterId) }));
  }

  @Allow('request.create')
  @Post('requests')
  async request(@Body() body: unknown, @Request() req: Req) {
    const d = parse(z.object({ partId: z.number().int().positive(), quantity: qty, purpose: text(200) }).strict(), body);
    if (!(await this.db.part.findUnique({ where: { id: d.partId } }))) throw fail(404, 'Part not found.');
    await this.db.partRequest.create({ data: { ...d, requesterId: req.user.id } });
    await this.log(req, 'request.created', d);
    return {};
  }

  @Allow('request.decide')
  @Post('requests/:id/decision')
  async decide(@Param('id') id: string, @Body() body: unknown, @Request() req: Req) {
    const { approve } = parse(z.object({ approve: z.boolean() }).strict(), body);
    const done = await this.db.partRequest.updateMany({
      where: { id: idParam(id), status: 'PENDING', requesterId: { not: req.user.id } },
      data: { status: approve ? 'APPROVED' : 'DECLINED', deciderId: req.user.id, decidedAt: new Date() },
    });
    if (!done.count) throw fail(409, 'This request cannot be decided by you or is already decided.');
    await this.log(req, approve ? 'request.approved' : 'request.declined', { id });
    return {};
  }

  @Allow('request.issue')
  @Post('requests/:id/issue')
  async issue(@Param('id') id: string, @Request() req: Req) {
    await this.db.locked(STOCK_LOCK, async (tx) => {
      const r = await tx.partRequest.findUnique({ where: { id: idParam(id) } });
      if (!r || r.status !== 'APPROVED') throw fail(409, 'Only approved requests can be issued.');
      await move(tx, req.user, r.partId, 'ISSUE', -r.quantity, r.purpose, `REQ-${r.id}`);
      await tx.partRequest.update({ where: { id: r.id }, data: { status: 'ISSUED' } });
    });
    await this.log(req, 'stock.issue', { request: id });
    return {};
  }

  // ---- Adjustments: storekeeper proposes, manager approves ----

  @Allow('adjustments.read')
  @Get('adjustments')
  async adjustments() {
    const rows = await this.db.adjustment.findMany({ orderBy: { id: 'desc' }, take: 100 });
    const parts = new Map((await this.db.part.findMany()).map((p) => [p.id, p]));
    const names = await this.names();
    return rows.map((r) => ({ ...r, part: parts.get(r.partId), requester: names.get(r.requesterId) }));
  }

  @Allow('adjustment.request')
  @Post('adjustments')
  async adjust(@Body() body: unknown, @Request() req: Req) {
    const d = parse(
      z
        .object({
          partId: z.number().int().positive(),
          delta: z
            .number()
            .int()
            .min(-100_000)
            .max(100_000)
            .refine((n) => n !== 0, 'cannot be zero'),
          reason: text(200),
        })
        .strict(),
      body,
    );
    if (!(await this.db.part.findUnique({ where: { id: d.partId } }))) throw fail(404, 'Part not found.');
    await this.db.adjustment.create({ data: { ...d, requesterId: req.user.id } });
    await this.log(req, 'adjustment.requested', d);
    return {};
  }

  @Allow('adjustment.decide')
  @Post('adjustments/:id/decision')
  async decideAdjustment(@Param('id') id: string, @Body() body: unknown, @Request() req: Req) {
    const { approve } = parse(z.object({ approve: z.boolean() }).strict(), body);
    await this.db.locked(STOCK_LOCK, async (tx) => {
      const a = await tx.adjustment.findUnique({ where: { id: idParam(id) } });
      if (!a || a.status !== 'PENDING') throw fail(409, 'This adjustment is already decided.');
      if (a.requesterId === req.user.id) throw fail(403, 'You cannot approve your own adjustment.');
      if (approve) await move(tx, req.user, a.partId, 'ADJUST', a.delta, a.reason, `ADJ-${a.id}`);
      await tx.adjustment.update({
        where: { id: a.id },
        data: { status: approve ? 'APPROVED' : 'DECLINED', deciderId: req.user.id, decidedAt: new Date() },
      });
    });
    await this.log(req, approve ? 'adjustment.approved' : 'adjustment.declined', { id });
    const recent = await this.db.adjustment.count({ where: { status: 'APPROVED', decidedAt: { gt: new Date(Date.now() - 3_600_000) } } });
    if (recent >= 5) await this.audit.alert('unusual-adjustments', 'high', 'Five or more stock adjustments were approved within an hour.');
    return {};
  }

  @Allow('reports.read')
  @Get('reports/stock.csv')
  async report(@Query() query: unknown, @Request() req: Req, @Res() res: Response) {
    const { kind } = parse(z.object({ kind: z.enum(['stock', 'movements']).default('stock') }).strict(), query);
    let rows: unknown[][];
    if (kind === 'movements') {
      const parts = new Map((await this.db.part.findMany()).map((p) => [p.id, p.partNumber]));
      const e = await this.db.stockEntry.findMany({ orderBy: { id: 'asc' } });
      rows = [
        ['Date', 'Part', 'Type', 'Change', 'Balance', 'Note', 'Reference', 'By'],
        ...e.map((x) => [x.at.toISOString(), parts.get(x.partId), x.kind, x.delta, x.balance, x.note, x.reference, x.username]),
      ];
    } else {
      const p = await this.db.part.findMany({ where: { archived: false }, orderBy: { location: 'asc' } });
      rows = [
        ['Shelf', 'Part number', 'Name', 'Stock', 'Reorder at', 'Price', 'Value'],
        ...p.map((x) => [x.location, x.partNumber, x.name, x.stock, x.reorderLevel, x.price, Number(x.price) * x.stock]),
      ];
    }
    await this.log(req, 'report.exported', { kind });
    const recent = await this.db.rateHit.count({ where: { key: `export:${req.user.id}`, at: { gt: new Date(Date.now() - 600_000) } } });
    await this.db.rateHit.create({ data: { key: `export:${req.user.id}` } });
    if (recent >= 9)
      await this.audit.alert('unusual-data-access', 'high', `${req.user.username} exported reports many times in ten minutes.`);
    res
      .set({ 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="guardedparts.csv"' })
      .send(rows.map((r) => r.map(csvCell).join(',')).join('\r\n'));
  }
}
