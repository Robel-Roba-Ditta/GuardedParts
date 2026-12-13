import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './lib.mjs';

const active = JSON.parse(fs.readFileSync(path.join(ROOT, 'docs', 'test-results', 'zap-active-report.json'), 'utf8'));
const alerts = (active.site || []).flatMap((s) => s.alerts || []);
const highMedLow = alerts.filter((a) => Number(a.riskcode) >= 1);
assert.equal(highMedLow.length, 0, `Unexpected non-info ZAP active alerts: ${JSON.stringify(highMedLow)}`);

const ops = fs.readFileSync(path.join(ROOT, 'docs', 'test-results', 'ops.tsv'), 'utf8');
for (const line of ['5.1-1\tPASS', '5.2-2\tPASS', '5.2-1\tPASS', '5.1-3\tPASS']) {
  assert.ok(ops.includes(line), `Missing ${line} in docs/test-results/ops.tsv`);
}

const ci = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
assert.match(ci, /--exclude docs\/test-results/);
assert.match(ci, /safe\.directory/);
assert.match(ci, /npx prisma generate/);
assert.match(ci, /zap-baseline\.py/);

const pen = fs.readFileSync(path.join(ROOT, 'docs', 'pentest-report.md'), 'utf8');
assert.match(pen, /\*\*not\*\* an independent penetration test/i);

console.log(`PASS | Stage 6.3: Active ZAP DAST (0 High/Med/Low, ${alerts.length} Info), ops.sh CI scans, and CI yaml checks verified`);
