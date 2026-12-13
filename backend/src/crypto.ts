import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

/** 32-byte keys are read from the environment; there is deliberately no default. */
export function key(name: 'DATA_KEY' | 'LOG_KEY' | 'HMAC_KEY' | 'PII_KEY'): Buffer {
  const k = Buffer.from(process.env[name] ?? '', 'base64');
  if (k.length !== 32) throw new Error(`${name} must be 32 random bytes, base64 encoded`);
  return k;
}

export const randomToken = (bytes = 32) => randomBytes(bytes).toString('base64url');
export const sha256 = (v: string | Buffer) => createHash('sha256').update(v).digest('hex');
export const hmac = (v: string) => createHmac('sha256', key('HMAC_KEY')).update(v).digest('hex');

export function encrypt(plain: Buffer, k: Buffer, iv = randomBytes(12)): Buffer {
  const c = createCipheriv('aes-256-gcm', k, iv);
  const body = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), body]);
}

export function decrypt(data: Buffer, k: Buffer): Buffer {
  const d = createDecipheriv('aes-256-gcm', k, data.subarray(0, 12), { authTagLength: 16 });
  d.setAuthTag(data.subarray(12, 28));
  return Buffer.concat([d.update(data.subarray(28)), d.final()]);
}

export const encryptText = (s: string, k: Buffer) => encrypt(Buffer.from(s), k).toString('base64');
export const decryptText = (s: string, k: Buffer) => decrypt(Buffer.from(s, 'base64'), k).toString();

// Names and email addresses are encrypted in the database. The prefix cannot occur in either.
export const SEALED = 'enc:';
export const sealName = (s: string) => SEALED + encryptText(s, key('PII_KEY'));
/** The IV comes from the address itself, so equal addresses still match for lookups and the unique index. */
export const sealEmail = (s: string) =>
  SEALED + encrypt(Buffer.from(s), key('PII_KEY'), Buffer.from(hmac(`email:${s}`), 'hex').subarray(0, 12)).toString('base64');
/** Placeholders of erased and masked accounts are stored in clear and returned as they are. */
export const reveal = (s: string) => (s.startsWith(SEALED) ? decryptText(s.slice(SEALED.length), key('PII_KEY')) : s);
/** Restricted session secrets and challenges are sealed at rest under DATA_KEY with a fresh random IV. */
export const sealSecret = (s: string) => SEALED + encryptText(s, key('DATA_KEY'));
export const revealSecret = (s: string) => (s.startsWith(SEALED) ? decryptText(s.slice(SEALED.length), key('DATA_KEY')) : s);
/** Constant-time string comparison for CSRF and secret token checks. */
export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

export interface Chained {
  prevHash: string;
  hash: string;
}

/** Keyed hash over the previous hash and the record, so rows cannot be altered, removed or reordered. */
export const chainHash = (prevHash: string, fields: unknown[]) => hmac(JSON.stringify([prevHash, ...fields]));

/** Returns the index of the first broken record, or -1 when the chain is intact. */
export function firstBroken<T extends Chained>(rows: T[], fields: (r: T) => unknown[], start = ''): number {
  let prev = start;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    if (r.prevHash !== prev || r.hash !== chainHash(prev, fields(r))) return i;
    prev = r.hash;
  }
  return -1;
}
