/**
 * Encrypted backup storage: a local copy and an object-locked offsite copy, each with a small
 * catalog file so a restore never depends on the database it is restoring.
 */
import {
  CreateBucketCommand,
  GetObjectCommand,
  ListObjectsV2Command,
  PutBucketLifecycleConfigurationCommand,
  PutObjectCommand,
  S3Client,
  type S3ClientConfig,
} from '@aws-sdk/client-s3';
import { execFile } from 'node:child_process';
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { decrypt, sha256 } from './crypto';

export const run = promisify(execFile);
export const DIR = process.env.BACKUP_DIR ?? '/backups';
const BUCKET = process.env.OFFSITE_BUCKET || 'guardedparts-offsite';
const LOCK_DAYS = 30;

export interface Entry {
  file: string;
  type: string;
  parent: string | null;
  sha256: string;
  /** Newest audit entry at backup time. Kept offsite, it exposes entries deleted from the end of the log. */
  logHead?: { id: number; hash: string; at: string };
  /** The uploaded datasheets as they were at backup time. */
  uploads?: { file: string; sha256: string };
}

export const backupKey = () => {
  const k = Buffer.from(process.env.BACKUP_KEY ?? '', 'base64');
  if (k.length !== 32) throw new Error('BACKUP_KEY must be 32 random bytes, base64 encoded');
  return k;
};

/** Validates offsite S3 configuration and enforces HTTPS-only transport when an endpoint is configured. */
export function buildS3Config(env: NodeJS.ProcessEnv = process.env): S3ClientConfig | null {
  const endpoint = env.OFFSITE_ENDPOINT?.trim() || '';
  const provider = env.OFFSITE_PROVIDER?.trim().toLowerCase() || '';
  if (!endpoint && provider !== 'aws') return null;
  if (endpoint && !endpoint.startsWith('https://')) throw new Error('OFFSITE_ENDPOINT must use https:// to encrypt backups in transit');
  const cfg: S3ClientConfig = {
    region: env.OFFSITE_REGION?.trim() || 'us-east-1',
    forcePathStyle: endpoint ? env.OFFSITE_FORCE_PATH_STYLE !== 'false' : env.OFFSITE_FORCE_PATH_STYLE === 'true',
  };
  if (endpoint) cfg.endpoint = endpoint;
  if (env.OFFSITE_KEY && env.OFFSITE_SECRET) cfg.credentials = { accessKeyId: env.OFFSITE_KEY, secretAccessKey: env.OFFSITE_SECRET };
  return cfg;
}

const s3Config = buildS3Config();
export const s3 = s3Config ? new S3Client(s3Config) : null;

export function offsiteKeepDays() {
  const keep = Number(process.env.BACKUP_KEEP_DAYS ?? 14);
  // Lifecycle expiration must never fire before the 30-day COMPLIANCE Object Lock ends.
  return Math.max(LOCK_DAYS + 1, Number.isFinite(keep) && keep > 0 ? Math.floor(keep) : LOCK_DAYS + 1);
}

export async function ensureBucket() {
  if (!s3) return;
  const days = offsiteKeepDays();
  for (let i = 0; i < 30; i++) {
    try {
      try {
        await s3.send(new CreateBucketCommand({ Bucket: BUCKET, ObjectLockEnabledForBucket: true }));
      } catch (e) {
        const name = (e as Error).name;
        if (name !== 'BucketAlreadyOwnedByYou' && name !== 'BucketAlreadyExists') throw e;
      }
      await s3.send(
        new PutBucketLifecycleConfigurationCommand({
          Bucket: BUCKET,
          LifecycleConfiguration: {
            Rules: [{ ID: 'expire-offsite-backups', Status: 'Enabled', Filter: { Prefix: '' }, Expiration: { Days: days } }],
          },
        }),
      );
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
  throw new Error('Could not initialize offsite bucket lifecycle configuration');
}

/** Writes the local copy, then the immutable offsite copy. Returns whether offsite succeeded. */
export async function store(entry: Entry, sealed: Buffer, uploads: Buffer) {
  const catalog = JSON.stringify(entry);
  await mkdir(DIR, { recursive: true });
  await writeFile(join(DIR, entry.file), sealed, { mode: 0o600 });
  await writeFile(join(DIR, entry.uploads!.file), uploads, { mode: 0o600 });
  await writeFile(join(DIR, `${entry.file}.json`), catalog, { mode: 0o600 });
  if (!s3) return false;
  const retain = new Date(Date.now() + LOCK_DAYS * 86_400_000);
  // The catalog goes last, so its presence means the copy is complete.
  for (const [Key, Body] of [
    [entry.file, sealed],
    [entry.uploads!.file, uploads],
    [`${entry.file}.json`, Buffer.from(catalog)],
  ] as const) {
    await s3.send(
      new PutObjectCommand({
        Bucket: BUCKET,
        Key,
        Body,
        ObjectLockMode: 'COMPLIANCE',
        ObjectLockRetainUntilDate: retain,
        ChecksumAlgorithm: 'SHA256',
      }),
    );
  }
  return true;
}

export async function read(name: string): Promise<Buffer> {
  if (!s3) return readFile(join(DIR, name));
  const o = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: name }));
  return Buffer.from(await o.Body!.transformToByteArray());
}

export async function latestCatalog(): Promise<string | undefined> {
  const names: string[] = [];
  if (s3) {
    // One listing returns at most 1000 keys, oldest first, so every page has to be read.
    let ContinuationToken: string | undefined;
    do {
      const page = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, ContinuationToken }));
      names.push(...(page.Contents ?? []).map((o) => o.Key!));
      ContinuationToken = page.IsTruncated ? page.NextContinuationToken : undefined;
    } while (ContinuationToken);
  } else names.push(...(await readdir(DIR)));
  return names
    .filter((n) => n.endsWith('.json'))
    .sort()
    .pop(); // names start with an ISO timestamp
}

/** Rebuilds a data directory in `out` from the newest chain (offsite copy first). */
export async function rebuild(work: string, out: string, uploadsOut = join(work, 'uploads')) {
  let name = await latestCatalog();
  const newest = name?.replace(/[.]json$/, '') ?? '';
  const chain: Entry[] = [];
  while (name) {
    const entry = JSON.parse((await read(name)).toString()) as Entry;
    chain.unshift(entry);
    name = entry.parent ? `${entry.parent}.json` : undefined;
  }
  if (!chain.length || chain[0].type !== 'full') throw new Error('No complete backup chain to restore');
  const dirs: string[] = [];
  for (const [i, entry] of chain.entries()) {
    const sealed = await read(entry.file);
    if (sha256(sealed) !== entry.sha256) throw new Error(`Checksum mismatch for ${entry.file}`);
    const dir = join(work, String(i));
    await mkdir(dir, { mode: 0o700 });
    await writeFile(`${dir}.tar.gz`, decrypt(sealed, backupKey()));
    await run('tar', ['-xzf', `${dir}.tar.gz`, '-C', dir]);
    dirs.push(dir);
  }
  await run('pg_combinebackup', [...dirs, '-o', out]);
  await mkdir(uploadsOut, { recursive: true });
  const { uploads } = chain[chain.length - 1];
  if (uploads) {
    const sealed = await read(uploads.file);
    if (sha256(sealed) !== uploads.sha256) throw new Error(`Checksum mismatch for ${uploads.file}`);
    await writeFile(join(work, 'uploads.tar.gz'), decrypt(sealed, backupKey()));
    await run('tar', ['-xzf', join(work, 'uploads.tar.gz'), '-C', uploadsOut, '--no-overwrite-dir']);
  }
  return { count: chain.length, newest, files: (await readdir(uploadsOut)).length };
}
