import assert from 'node:assert/strict';
import { dc, signIn, sleep, sql, stepUpAndDo } from './lib.mjs';

// 1. Plain HTTP to offsite:9000 must fail (SeaweedFS runs HTTPS-only on port 9000)
const httpOut = dc(['exec', '-T', 'worker', 'node', '-e',
  "fetch('http://offsite:9000').then(async r=>{console.log('HTTP:'+r.status+':'+(await r.text()));process.exit(1)}).catch(e=>{console.log('HTTP_ERR:'+e.message)})"], { allowFail: true });
assert.ok(httpOut.includes('Client sent an HTTP request to an HTTPS server') || httpOut.includes('HTTP_ERR:'), `Plain HTTP unexpectedly succeeded: ${httpOut}`);

// 2. HTTPS without CA trust must fail verification
const noCaOut = dc(['exec', '-T', '-e', 'NODE_EXTRA_CA_CERTS=', 'worker', 'node', '-e',
  "fetch('https://offsite:9000').then(()=>{console.log('TRUSTED_UNEXPECTED');process.exit(1)}).catch(e=>{console.log('CA_ERR:'+(e.cause?.code||e.message))})"], { allowFail: true });
assert.ok(noCaOut.includes('CA_ERR:'), `Untrusted CA check did not fail properly: ${noCaOut}`);

// 3. HTTPS with CA cert must verify TLS 1.2+ and match CN=offsite
const tlsCheck = JSON.parse(dc(['exec', '-T', 'worker', 'node', '-e', `
  const tls = require('node:tls'), fs = require('node:fs');
  const s = tls.connect({ host: 'offsite', port: 9000, servername: 'offsite', ca: fs.readFileSync('/app/certs/ca.crt'), rejectUnauthorized: true }, () => {
    console.log(JSON.stringify({ authorized: s.authorized, proto: s.getProtocol(), cn: s.getPeerCertificate().subject?.CN }));
    s.end();
  });
`]));
assert.equal(tlsCheck.authorized, true);
assert.match(tlsCheck.proto, /^TLSv1\.[23]$/);
assert.equal(tlsCheck.cn, 'offsite');

// 4. API must remain completely isolated from offsite
assert.match(dc(['exec', '-T', 'api', 'node', '-e', "fetch('https://offsite:9000').then(()=>process.exit(1))"], { allowFail: true }), /^FAILED/);

// 5. End-to-end backup over HTTPS, Object Lock COMPLIANCE check, and offsite restore-test
const { client: admin } = await signIn('abel.admin');
const beforeRuns = await admin.req('GET', 'backups');
assert.equal(beforeRuns.status, 200);
const beforeMaxId = Math.max(0, ...beforeRuns.body.map((r) => r.id));

const bRes = await stepUpAndDo(admin, 'abel.admin', 'POST', 'backups', { type: 'full' });
assert.equal(bRes.status, 201, bRes.text);
let run;
for (let i = 0; i < 60; i++) {
  run = (await admin.req('GET', 'backups')).body.find((r) => r.id > beforeMaxId && r.type === 'full');
  if (run?.status === 'ok' || run?.status === 'failed') break;
  await sleep(1000);
}
assert.equal(run?.status, 'ok', `HTTPS backup failed: ${JSON.stringify(run)}`);
assert.equal(run?.offsite, true);

const lockCheck = JSON.parse(dc(['exec', '-T', 'worker', 'node', '-e', `
  const { S3Client, ListObjectVersionsCommand, DeleteObjectCommand, HeadObjectCommand } = require('@aws-sdk/client-s3');
  const s = new S3Client({ endpoint: process.env.OFFSITE_ENDPOINT, region: process.env.OFFSITE_REGION || 'us-east-1', forcePathStyle: true, credentials: { accessKeyId: process.env.OFFSITE_KEY, secretAccessKey: process.env.OFFSITE_SECRET } });
  const B = process.env.OFFSITE_BUCKET || 'guardedparts-offsite', K = '${run.file}';
  (async () => {
    const v = (await s.send(new ListObjectVersionsCommand({ Bucket: B, Prefix: K }))).Versions.find((x) => x.Key === K);
    let deleted = true;
    try { await s.send(new DeleteObjectCommand({ Bucket: B, Key: K, VersionId: v.VersionId, BypassGovernanceRetention: true })); } catch { deleted = false; }
    const h = await s.send(new HeadObjectCommand({ Bucket: B, Key: K, VersionId: v.VersionId }));
    console.log(JSON.stringify({ deleted, mode: h.ObjectLockMode }));
  })();
`]));
assert.equal(lockCheck.deleted, false);
assert.equal(lockCheck.mode, 'COMPLIANCE');

const afterFullId = run.id;
const rRes = await stepUpAndDo(admin, 'abel.admin', 'POST', 'backups', { type: 'restore-test' });
assert.equal(rRes.status, 201, rRes.text);
let rRun;
for (let i = 0; i < 60; i++) {
  rRun = (await admin.req('GET', 'backups')).body.find((r) => r.id > afterFullId && r.type === 'restore-test');
  if (rRun?.status === 'ok' || rRun?.status === 'failed') break;
  await sleep(1000);
}
assert.equal(rRun?.status, 'ok', `HTTPS offsite restore-test failed: ${JSON.stringify(rRun)}`);
assert.match(rRun.message, /Restored \d+ backup\(s\)/);
assert.ok(Number(sql(`SELECT count(*) FROM "AuditLog" WHERE action='restore.test' AND result='ok'`)) >= 1);

console.log(`PASS | Stage 6.1: Offsite S3 HTTPS (${tlsCheck.proto}, CA verified, plain HTTP refused), ObjectLock=${lockCheck.mode}, backup & restore-test (${rRun.message})`);
