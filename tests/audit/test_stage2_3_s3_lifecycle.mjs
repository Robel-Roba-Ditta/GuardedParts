import assert from 'node:assert/strict';
import { dc } from './lib.mjs';

const keepDays = Number(dc(['exec', '-T', 'worker', 'sh', '-c', 'echo "${BACKUP_KEEP_DAYS:-14}"']).trim());
const expectedDays = Math.max(31, keepDays);

const checkScript = `
  const { S3Client, GetBucketLifecycleConfigurationCommand } = require('@aws-sdk/client-s3');
  const s3 = new S3Client({
    endpoint: process.env.OFFSITE_ENDPOINT,
    region: 'us-east-1',
    forcePathStyle: true,
    credentials: { accessKeyId: process.env.OFFSITE_KEY, secretAccessKey: process.env.OFFSITE_SECRET },
  });
  (async () => {
    const res = await s3.send(new GetBucketLifecycleConfigurationCommand({ Bucket: process.env.OFFSITE_BUCKET || 'guardedparts-offsite' }));
    console.log(JSON.stringify(res.Rules || []));
  })();
`;

const rules = JSON.parse(dc(['exec', '-T', 'worker', 'node', '-e', checkScript]));
assert.ok(Array.isArray(rules) && rules.length >= 1, 'Expected at least one lifecycle rule');
const rule = rules.find((r) => r.ID === 'expire-offsite-backups');
assert.ok(rule, `Missing expire-offsite-backups rule: ${JSON.stringify(rules)}`);
assert.equal(rule.Status, 'Enabled');
assert.equal(rule.Expiration?.Days, expectedDays);
assert.ok(rule.Expiration.Days >= 30, 'Lifecycle expiration must never be shorter than 30d Object Lock');

console.log(`PASS | Stage 2.3: S3 lifecycle rule active on guardedparts-offsite (Status=${rule.Status}, Expiration.Days=${rule.Expiration.Days}, BACKUP_KEEP_DAYS=${keepDays})`);
