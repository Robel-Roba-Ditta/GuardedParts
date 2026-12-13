import { chainHash, decrypt, encrypt, firstBroken } from '../src/crypto';
import { can, passwordProblems, roleDecisionError } from '../src/policy';
import { csvCell, sniff } from '../src/stock';

beforeAll(() => {
  process.env.HMAC_KEY = Buffer.alloc(32, 1).toString('base64');
});

describe('password policy', () => {
  it('accepts a long mixed password', () => expect(passwordProblems('Tr7!vexed-Otter-lamp')).toEqual([]));
  it.each(['short1!A', 'alllowercase-123', 'MyPassword-2026!'])('rejects %s', (p) => expect(passwordProblems(p).length).toBeGreaterThan(0));
  it('rejects personal details', () => expect(passwordProblems('Samuel-2026-xyz!', ['samuel']).length).toBe(1));
});

describe('role based access', () => {
  it('keeps least privilege', () => {
    expect(can('TECHNICIAN', 'stock.move')).toBe(false);
    expect(can('ADMIN', 'stock.move')).toBe(false);
    expect(can('ADMIN', 'logs.read')).toBe(false);
    expect(can('AUDITOR', 'parts.write')).toBe(false);
    expect(can('STOREKEEPER', 'adjustment.decide')).toBe(false);
  });
  const req = { userId: 5, requesterId: 5, fromRole: 'TECHNICIAN' as const, toRole: 'MANAGER' as const };
  it('blocks self approval', () => expect(roleDecisionError({ id: 5, role: 'AUDITOR' }, req)).toMatch(/cannot decide/));
  it('needs an auditor for privileged roles', () => expect(roleDecisionError({ id: 1, role: 'ADMIN' }, req)).toMatch(/Auditor/));
  it('lets the auditor approve', () => expect(roleDecisionError({ id: 2, role: 'AUDITOR' }, req)).toBeNull());
});

describe('tamper evidence and encryption', () => {
  const fields = (r: { v: string }) => [r.v];
  const build = () => {
    let prev = '';
    return ['a', 'b', 'c'].map((v) => {
      const row = { v, prevHash: prev, hash: chainHash(prev, [v]) };
      prev = row.hash;
      return row;
    });
  };
  it('accepts an intact chain', () => expect(firstBroken(build(), fields)).toBe(-1));
  it('detects an edit', () => {
    const rows = build();
    rows[1].v = 'x';
    expect(firstBroken(rows, fields)).toBe(1);
  });
  it('detects a deletion', () => {
    const rows = build();
    rows.splice(1, 1);
    expect(firstBroken(rows, fields)).toBe(1);
  });
  it('rejects altered ciphertext', () => {
    const k = Buffer.alloc(32, 2);
    const c = encrypt(Buffer.from('secret'), k);
    expect(decrypt(c, k).toString()).toBe('secret');
    c[c.length - 1] ^= 1;
    expect(() => decrypt(c, k)).toThrow();
  });
});

describe('input and output handling', () => {
  it('checks upload content, not names', () => {
    expect(sniff(Buffer.from('%PDF-1.7'))?.ext).toBe('pdf');
    expect(sniff(Buffer.from('<html><script>'))).toBeNull();
  });
  it('neutralises spreadsheet formulas', () => {
    expect(csvCell('=HYPERLINK("x")')).toBe('"\'=HYPERLINK(""x"")"');
    expect(csvCell(-3)).toBe('"-3"');
  });
});

describe('offsite catalog', () => {
  it('reads every page of the listing, so the newest backup is found', async () => {
    process.env.OFFSITE_ENDPOINT = 'https://offsite.invalid';
    process.env.OFFSITE_KEY = 'test';
    process.env.OFFSITE_SECRET = 'test';
    jest.resetModules();
    const { S3Client } = require('@aws-sdk/client-s3');
    const send = jest
      .spyOn(S3Client.prototype, 'send')
      .mockImplementation((async (command: { input: { ContinuationToken?: string } }) =>
        command.input.ContinuationToken
          ? { Contents: [{ Key: '2026-12-02-full.enc.json' }], IsTruncated: false }
          : { Contents: [{ Key: '2026-11-01-full.enc.json' }], IsTruncated: true, NextContinuationToken: 'next' }) as never);
    const { latestCatalog } = require('../src/backup-store');
    expect(await latestCatalog()).toBe('2026-12-02-full.enc.json');
    expect(send).toHaveBeenCalledTimes(2);
    send.mockRestore();
  });

  it('rejects plain http OFFSITE_ENDPOINT and supports custom/AWS S3 configuration', () => {
    const { buildS3Config } = require('../src/backup-store');
    expect(() => buildS3Config({ OFFSITE_ENDPOINT: 'http://insecure.local:9000' })).toThrow(/https:\/\//);
    const b2 = buildS3Config({
      OFFSITE_ENDPOINT: 'https://s3.us-west-004.backblazeb2.com',
      OFFSITE_BUCKET: 'my-locked-bucket',
      OFFSITE_REGION: 'us-west-004',
      OFFSITE_FORCE_PATH_STYLE: 'false',
      OFFSITE_KEY: 'k',
      OFFSITE_SECRET: 's',
    });
    expect(b2).toMatchObject({ endpoint: 'https://s3.us-west-004.backblazeb2.com', region: 'us-west-004', forcePathStyle: false });
    const aws = buildS3Config({ OFFSITE_PROVIDER: 'aws', OFFSITE_REGION: 'eu-central-1' });
    expect(aws).toMatchObject({ region: 'eu-central-1', forcePathStyle: false });
  });
});

describe('built-in CAPTCHA', () => {
  const { createHash } = require('node:crypto');
  const { solves } = require('../src/policy');
  it('accepts only a number that was actually searched for', () => {
    let nonce = 0;
    while (createHash('sha256').update(`salt:${nonce}`).digest().readUInt32BE(0) >>> 24 !== 0) nonce++;
    expect(solves('salt', String(nonce), 8)).toBe(true);
    expect(solves('salt', String(nonce), 32)).toBe(false);
  });
});

describe('personal data at rest', () => {
  const { reveal, sealEmail, sealName } = require('../src/crypto');
  beforeAll(() => {
    process.env.PII_KEY = Buffer.alloc(32, 7).toString('base64');
    process.env.HMAC_KEY ??= Buffer.alloc(32, 9).toString('base64');
  });
  it('hides names and addresses, and keeps addresses searchable', () => {
    expect(sealName('Meron Alemu')).not.toContain('Meron');
    expect(sealName('Meron Alemu')).not.toBe(sealName('Meron Alemu'));
    expect(sealEmail('a@b.et')).toBe(sealEmail('a@b.et'));
    expect(reveal(sealEmail('a@b.et'))).toBe('a@b.et');
    expect(reveal('Erased user')).toBe('Erased user');
  });
});

describe('registration enumeration prevention', () => {
  it('returns identical response for email and username collisions without mailing attacker on username collision', async () => {
    process.env.PII_KEY = Buffer.alloc(32, 7).toString('base64');
    process.env.RECAPTCHA_SECRET = 'unit-test-mock';
    process.env.HIBP = 'off';
    const fetchMock = jest.spyOn(global, 'fetch').mockResolvedValue({
      ok: true,
      json: async () => ({ success: true, score: 0.9, action: 'register' }),
    } as Response);
    try {
      const { AuthController } = require('../src/auth');
      const { sealEmail } = require('../src/crypto');
      const mail = { send: jest.fn().mockResolvedValue(undefined) };
      const audit = { record: jest.fn().mockResolvedValue(undefined) };
      const limiter = { hit: jest.fn().mockResolvedValue(undefined) };
      const sessions = {};
      const db = {
        user: {
          findUnique: jest.fn(async ({ where }: { where: { email?: string; username?: string } }) => {
            if (where.email === sealEmail('real@guardedparts.local')) return { id: 1, username: 'real.user' };
            if (where.username === 'real.user') return { id: 1, username: 'real.user' };
            return null;
          }),
        },
        retiredName: { findUnique: jest.fn().mockResolvedValue(null) },
      };
      const ctrl = new AuthController(db as never, audit as never, mail as never, limiter as never, sessions as never);
      const req = { ip: '127.0.0.1' } as never;

      const emailHit = await ctrl.register(
        {
          username: 'fresh.name',
          email: 'real@guardedparts.local',
          fullName: 'Test Person',
          password: 'Tr7!vexed-Otter-lamp',
          captcha: 'mock-token',
        },
        req,
      );
      expect(mail.send).toHaveBeenCalledTimes(1);
      expect(mail.send).toHaveBeenCalledWith('real@guardedparts.local', expect.any(String), expect.stringContaining('email address'));

      mail.send.mockClear();
      const userHit = await ctrl.register(
        {
          username: 'real.user',
          email: 'attacker@evil.example',
          fullName: 'Test Person',
          password: 'Tr7!vexed-Otter-lamp',
          captcha: 'mock-token',
        },
        req,
      );
      expect(mail.send).not.toHaveBeenCalled();
      expect(userHit).toEqual(emailHit);
      expect(audit.record).toHaveBeenCalledWith(expect.objectContaining({ action: 'register.collision', result: 'denied' }));
    } finally {
      fetchMock.mockRestore();
      delete process.env.RECAPTCHA_SECRET;
      delete process.env.HIBP;
    }
  });
});

describe('offsite lifecycle retention', () => {
  const { offsiteKeepDays } = require('../src/backup-store');
  it('never expires earlier than the 30-day Object Lock and honors larger BACKUP_KEEP_DAYS', () => {
    const prev = process.env.BACKUP_KEEP_DAYS;
    try {
      process.env.BACKUP_KEEP_DAYS = '14';
      expect(offsiteKeepDays()).toBe(31);
      process.env.BACKUP_KEEP_DAYS = '45';
      expect(offsiteKeepDays()).toBe(45);
    } finally {
      if (prev === undefined) delete process.env.BACKUP_KEEP_DAYS;
      else process.env.BACKUP_KEEP_DAYS = prev;
    }
  });
});

describe('offline breached-password fallback', () => {
  it('rejects bundled common breached passwords when HIBP is unreachable and honors HIBP_FAIL_MODE=closed', async () => {
    const prevHibp = process.env.HIBP;
    const prevMode = process.env.HIBP_FAIL_MODE;
    delete process.env.HIBP;
    process.env.HIBP_FAIL_MODE = 'fallback';
    const { Logger } = require('@nestjs/common');
    const warnSpy = jest.spyOn(Logger.prototype, 'warn').mockImplementation(() => {});
    const fetchMock = jest
      .spyOn(global, 'fetch')
      .mockRejectedValue(Object.assign(new Error('network down'), { cause: { code: 'ENOTFOUND' } }));
    try {
      const { assertGoodPassword } = require('../src/auth');
      await expect(assertGoodPassword('P@ssw0rd1234!', ['test'])).rejects.toMatchObject({
        status: 400,
        response: expect.objectContaining({ message: expect.stringMatching(/breach/i) }),
      });
      await expect(assertGoodPassword('Summer2024!@#', ['test'])).rejects.toMatchObject({
        status: 400,
        response: expect.objectContaining({ message: expect.stringMatching(/breach/i) }),
      });
      await expect(assertGoodPassword('Qx9!mZp#4kLr7vW2', ['test'])).resolves.toBeUndefined();
      expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('fail_mode=fallback'));

      process.env.HIBP_FAIL_MODE = 'closed';
      await expect(assertGoodPassword('Qx9!mZp#4kLr7vW2', ['test'])).rejects.toMatchObject({ status: 503 });
      expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('fail_mode=closed'));
    } finally {
      fetchMock.mockRestore();
      warnSpy.mockRestore();
      if (prevHibp === undefined) delete process.env.HIBP;
      else process.env.HIBP = prevHibp;
      if (prevMode === undefined) delete process.env.HIBP_FAIL_MODE;
      else process.env.HIBP_FAIL_MODE = prevMode;
    }
  });
});

describe('trusted proxy IP matching', () => {
  const { isIpInCidrs, normalizeIp } = require('../src/http');
  it('accepts only configured internal proxy CIDRs and strips ::ffff: prefix', () => {
    const cidrs = ['172.16.0.0/12', '10.0.0.0/8'];
    expect(normalizeIp('::ffff:172.20.0.4')).toBe('172.20.0.4');
    expect(isIpInCidrs('::ffff:172.20.0.4', cidrs)).toBe(true);
    expect(isIpInCidrs('10.1.2.3', cidrs)).toBe(true);
    expect(isIpInCidrs('127.0.0.1', cidrs)).toBe(false);
    expect(isIpInCidrs('198.51.100.22', cidrs)).toBe(false);
  });
});

describe('reCAPTCHA v3 & PoW hardening', () => {
  it('enforces action/score/HTTP-fail-closed on reCAPTCHA v3 and rejects honeypot and fast PoW submits', async () => {
    process.env.HMAC_KEY ??= Buffer.alloc(32, 9).toString('base64');
    process.env.PII_KEY = Buffer.alloc(32, 7).toString('base64');
    const prevSecret = process.env.RECAPTCHA_SECRET;
    const prevScore = process.env.RECAPTCHA_MIN_SCORE;
    const prevMin = process.env.CAPTCHA_MIN_MS;
    const { Logger } = require('@nestjs/common');
    const warnSpy = jest.spyOn(Logger.prototype, 'warn').mockImplementation(() => {});
    const fetchMock = jest.spyOn(global, 'fetch');
    const { AuthController, assertHuman } = require('../src/auth');
    const { hmac } = require('../src/crypto');
    const policy = require('../src/policy');
    const limiter = { hit: jest.fn().mockResolvedValue(undefined) };
    try {
      process.env.RECAPTCHA_SECRET = 'unit-secret';
      process.env.RECAPTCHA_MIN_SCORE = '0.5';

      fetchMock.mockResolvedValueOnce({ ok: false, status: 500 } as Response);
      await expect(assertHuman('tok', 'register', '1.2.3.4', limiter)).rejects.toMatchObject({ status: 400 });

      fetchMock.mockRejectedValueOnce(new Error('network timeout'));
      await expect(assertHuman('tok', 'register', '1.2.3.4', limiter)).rejects.toMatchObject({ status: 400 });

      fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ success: false, action: 'register', score: 0.9 }) } as Response);
      await expect(assertHuman('tok', 'register', '1.2.3.4', limiter)).rejects.toMatchObject({ status: 400 });

      fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ success: true, action: 'other', score: 0.9 }) } as Response);
      await expect(assertHuman('tok', 'register', '1.2.3.4', limiter)).rejects.toMatchObject({ status: 400 });

      fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ success: true, action: 'register', score: 0.3 }) } as Response);
      await expect(assertHuman('tok', 'register', '1.2.3.4', limiter)).rejects.toMatchObject({ status: 400 });

      process.env.RECAPTCHA_MIN_SCORE = '0.8';
      fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ success: true, action: 'register', score: 0.7 }) } as Response);
      await expect(assertHuman('tok', 'register', '1.2.3.4', limiter)).rejects.toMatchObject({ status: 400 });

      fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ success: true, action: 'register', score: 0.85 }) } as Response);
      await expect(assertHuman('tok', 'register', '1.2.3.4', limiter)).resolves.toBeUndefined();

      // Honeypot check in register()
      delete process.env.RECAPTCHA_SECRET;
      const audit = { record: jest.fn().mockResolvedValue(undefined) };
      const ctrl = new AuthController({ user: {}, retiredName: {} } as never, audit as never, {} as never, limiter as never, {} as never);
      await expect(
        ctrl.register(
          {
            username: 'hp.user',
            email: 'hp@example.com',
            fullName: 'Test Person',
            password: 'Tr7!vexed-Otter-lamp',
            website: 'http://spam.example',
            captcha: 'x',
          },
          { ip: '127.0.0.1' } as never,
        ),
      ).rejects.toMatchObject({ status: 400 });
      expect(audit.record).toHaveBeenCalledWith(expect.objectContaining({ action: 'register.honeypot', result: 'denied' }));

      // Minimum time-to-submit check on fallback challenge
      process.env.CAPTCHA_MIN_MS = '2000';
      const solveSpy = jest.spyOn(policy, 'solves').mockReturnValue(true);
      try {
        const fastExpires = Date.now() + 10 * 60_000 - 200; // only 200ms since issued
        const fastTok = `s1.${fastExpires}.${hmac(`captcha:s1:${fastExpires}`)}.0`;
        await expect(assertHuman(fastTok, 'register', '127.0.0.1', limiter)).rejects.toMatchObject({ status: 400 });

        const okExpires = Date.now() + 10 * 60_000 - 2500; // 2500ms >= 2000ms
        const okTok = `s2.${okExpires}.${hmac(`captcha:s2:${okExpires}`)}.0`;
        await expect(assertHuman(okTok, 'register', '127.0.0.1', limiter)).resolves.toBeUndefined();
      } finally {
        solveSpy.mockRestore();
      }
    } finally {
      fetchMock.mockRestore();
      warnSpy.mockRestore();
      if (prevSecret === undefined) delete process.env.RECAPTCHA_SECRET;
      else process.env.RECAPTCHA_SECRET = prevSecret;
      if (prevScore === undefined) delete process.env.RECAPTCHA_MIN_SCORE;
      else process.env.RECAPTCHA_MIN_SCORE = prevScore;
      if (prevMin === undefined) delete process.env.CAPTCHA_MIN_MS;
      else process.env.CAPTCHA_MIN_MS = prevMin;
    }
  });
});

describe('passkey removal ownership scoping', () => {
  it('deletes only passkey owned by authenticated user and logs passkey.removed', async () => {
    const { AccountController } = require('../src/auth');
    const audit = { record: jest.fn().mockResolvedValue(undefined) };
    const deleteMany = jest.fn().mockResolvedValueOnce({ count: 0 }).mockResolvedValueOnce({ count: 1 });
    const ctrl = new AccountController({ passkey: { deleteMany } } as never, audit as never, {} as never, {} as never, {} as never);
    const req = { user: { id: 42, username: 'samuel.tech' }, ip: '127.0.0.1' } as never;

    await expect(ctrl.removePasskey('credId123', req)).rejects.toMatchObject({ status: 404 });
    await expect(ctrl.removePasskey('credId123', req)).resolves.toEqual({});
    expect(deleteMany).toHaveBeenCalledWith({ where: { id: 'credId123', userId: 42 } });
    expect(audit.record).toHaveBeenCalledWith(expect.objectContaining({ action: 'passkey.removed', username: 'samuel.tech' }));
  });
});

describe('alert routing, webhook signing, and SMTP config', () => {
  it('routes alerts by severity and escalation tier and signs outbound webhook payloads', async () => {
    const { buildSmtpConfig, postAlertWebhook, routeAlert } = require('../src/core');
    expect(routeAlert('medium', false)).toMatchObject({ roles: ['AUDITOR'], webhookTier: 'primary', includeEscalationContacts: false });
    expect(routeAlert('critical', false)).toMatchObject({
      roles: ['AUDITOR', 'ADMIN'],
      webhookTier: 'all',
      includeEscalationContacts: false,
    });
    expect(routeAlert('high', true)).toMatchObject({ roles: ['ADMIN'], webhookTier: 'escalation', includeEscalationContacts: true });

    const smtp = buildSmtpConfig({
      SMTP_HOST: 'smtp.example.org',
      SMTP_PORT: '587',
      SMTP_SECURE: 'false',
      SMTP_REQUIRE_TLS: 'true',
      SMTP_USER: 'u',
      SMTP_PASS: 'p',
    });
    expect(smtp).toMatchObject({ host: 'smtp.example.org', port: 587, secure: false, requireTLS: true, auth: { user: 'u', pass: 'p' } });

    const fetchMock = jest.spyOn(global, 'fetch').mockResolvedValue({ ok: true, status: 200 } as Response);
    try {
      await postAlertWebhook(
        'https://hooks.example.test/alerts',
        {
          id: 7,
          type: 'failed-logins',
          severity: 'high',
          message: 'Locked',
          escalated: false,
          at: new Date('2026-12-13T00:00:00Z'),
        },
        { ALERT_WEBHOOK_SECRET: 'hook-secret', ALERT_WEBHOOK_CHAT_ID: 'chat-1' },
      );
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0];
      expect(url).toBe('https://hooks.example.test/alerts');
      expect((init?.headers as Record<string, string>)['x-guardedparts-signature']).toMatch(/^sha256=[0-9a-f]{64}$/);
      const payload = JSON.parse(String(init?.body));
      expect(payload).toMatchObject({ event: 'alert.created', type: 'failed-logins', severity: 'high', chat_id: 'chat-1' });
      expect(typeof payload.text).toBe('string');
      expect(payload.text).toBe(payload.content);
    } finally {
      fetchMock.mockRestore();
    }
  });
});

describe('centralized Loki log serialization', () => {
  it('groups streams cleanly with ascending nanosecond timestamps and no encrypted detail blobs', async () => {
    const { toLokiPayload, pushToLoki } = require('../src/core');
    const built = toLokiPayload('guardedparts-audit', 'audit-db', [
      { at: new Date(1_700_000_002_000), labels: { category: 'auth', result: 'failed' }, payload: { id: 2, action: 'login' } },
      { at: new Date(1_700_000_001_000), labels: { category: 'auth', result: 'failed' }, payload: { id: 1, action: 'login' } },
    ]);
    expect(built.streams).toHaveLength(1);
    expect(built.streams[0].stream).toEqual({ job: 'guardedparts-audit', service: 'audit-db', category: 'auth', result: 'failed' });
    expect(built.streams[0].values[0][0]).toBe('1700000001000000000');
    expect(built.streams[0].values[1][0]).toBe('1700000002000000000');

    const fetchMock = jest.spyOn(global, 'fetch').mockResolvedValue({ ok: true, status: 204 } as Response);
    try {
      await pushToLoki('http://loki:3100/loki/api/v1/push', 'guardedparts-api', 'api', [
        { at: new Date(1_700_000_003_000), labels: { level: 'error' }, payload: { reference: 'ref123' } },
      ]);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      fetchMock.mockRestore();
    }
  });
});

describe('session CSRF, challenge, and device metadata encryption at rest', () => {
  it('seals session CSRF tokens and userAgent at rest and verifies via revealSecret/safeEqual', async () => {
    process.env.DATA_KEY = Buffer.alloc(32, 5).toString('base64');
    process.env.PII_KEY = Buffer.alloc(32, 7).toString('base64');
    const { reveal, revealSecret, safeEqual, sealSecret } = require('../src/crypto');
    const { Sessions } = require('../src/http');

    const token = 'csrf-secret-value';
    const sealed = sealSecret(token);
    expect(sealed.startsWith('enc:')).toBe(true);
    expect(sealed).not.toContain(token);
    expect(safeEqual(revealSecret(sealed), token)).toBe(true);
    expect(safeEqual(revealSecret(sealed), 'wrong')).toBe(false);

    const create = jest.fn().mockResolvedValue(undefined);
    const cookie = jest.fn();
    const sessions = new Sessions({ session: { create } } as never);
    await sessions.start(
      { cookie } as never,
      { ip: '127.0.0.1', headers: { 'user-agent': 'Mozilla/5.0 UnitTest' } } as never,
      1,
      true,
      true,
    );
    const arg = create.mock.calls[0][0].data;
    expect(arg.csrf).toMatch(/^enc:[A-Za-z0-9+/=]+$/);
    expect(arg.userAgent).toMatch(/^enc:[A-Za-z0-9+/=]+$/);
    expect(reveal(arg.userAgent)).toBe('Mozilla/5.0 UnitTest');
  });
});
