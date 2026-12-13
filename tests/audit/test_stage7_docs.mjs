import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './lib.mjs';

// 7.1: docs/code-review.md contains OWASP ASVS checklist, real priority file paths, and blank human sign-off table
const codeReview = fs.readFileSync(path.join(ROOT, 'docs', 'code-review.md'), 'utf8');
assert.match(codeReview, /Review 2: peer review by a person \(`REQUIRES HUMAN ACTION` — 5\.1-2\)/);
assert.match(codeReview, /OWASP ASVS \/ Top 10 Peer Review Checklist/);
for (const realFile of [
  'backend/src/auth.ts',
  'backend/src/http.ts',
  'backend/src/policy.ts',
  'backend/src/admin.ts',
  'backend/src/stock.ts',
  'backend/src/crypto.ts',
  'backend/src/worker.ts',
  'backend/src/backup-store.ts',
  'frontend/src/api.ts',
  'deploy/nginx.conf',
  'deploy/lb.conf',
]) {
  assert.ok(codeReview.includes(realFile), `code-review.md missing priority path ${realFile}`);
  assert.ok(fs.existsSync(path.join(ROOT, realFile)), `code-review.md references non-existent file ${realFile}`);
}
// Ensure blank human review table does not have fabricated reviewer rows
assert.match(codeReview, /\| Reviewer \(Full Name & ID\) \| Date \| Branch \/ Commit \|/);
assert.match(codeReview, /\n\| \| \| \| \| \| \| \|\s*\n/);

// 7.2: docs/incident-response.md clearly tags demo placeholders and keeps production roster blank
const ir = fs.readFileSync(path.join(ROOT, 'docs', 'incident-response.md'), 'utf8');
assert.match(ir, /DEMO PLACEHOLDERS ONLY/);
assert.match(ir, /demo placeholder/i);
assert.match(ir, /Production Incident Response Roster \(`REQUIRES HUMAN ACTION` — Fill Real Details\)/);
assert.match(ir, /\| Incident Lead \(Security Auditor\) \| \| \| \| \|/);
for (const url of ['https://eca.et', 'https://ethiocert.insa.gov.et', 'https://www.justice.gov.et']) {
  assert.ok(ir.includes(url), `incident-response.md missing authority URL ${url}`);
}

// 7.3: docs/training.md & docs/compliance.md have awareness/phishing plan and pre-filled quarterly review template without fabricated evidence
const training = fs.readFileSync(path.join(ROOT, 'docs', 'training.md'), 'utf8');
assert.match(training, /Awareness Campaign Schedule \(`REQUIRES HUMAN ACTION` — 6\.3-2\)/);
assert.match(training, /Simulated Phishing Exercise Plan \(`REQUIRES HUMAN ACTION` — 6\.3-2\)/);
assert.match(training, /Campaign & Phishing Execution Record \(`REQUIRES HUMAN ACTION` — Do Not Fabricate\)/);
assert.match(training, /\n\| \| \| \| \| \| \| \| \|\s*\n/);

const compliance = fs.readFileSync(path.join(ROOT, 'docs', 'compliance.md'), 'utf8');
assert.match(compliance, /Periodic Security Review Minutes Template \(`REQUIRES HUMAN ACTION` — 8-3\)/);
assert.match(compliance, /Pre-Filled First Review Agenda/);
assert.match(compliance, /\| 1 \| \| \| \| Open \|/);

// 7.4: docs/compliance.md official sources & Gazette caveat markers
for (const legal of [
  '1321/2024',
  '24 July 2024',
  '958/2016',
  '7 July 2016',
  'Year 22, No. 83',
  'Article 24',
  'Article 2(5)',
  'https://eca.et',
  'https://insa.gov.et',
  'https://ethiocert.insa.gov.et',
  'https://www.justice.gov.et',
  'UNVERIFIED, check against the official Gazette',
]) {
  assert.ok(compliance.includes(legal), `compliance.md missing legal reference/caveat: ${legal}`);
}

// Check requirement-mapping.md consistency
const rm = fs.readFileSync(path.join(ROOT, 'docs', 'requirement-mapping.md'), 'utf8');
assert.match(rm, /\*\*68 Tested\*\*, \*\*6 Documented\*\*, \*\*10 Partial\*\*, \*\*1 Not verifiable\*\*, \*\*0 FAILED\*\*/);
for (const partialId of ['1.2-3', '3-3', '5.1-2', '5.2-3', '5.2-4', '6.1-3', '6.3-2', '8-1', '8-3', '8-5']) {
  const row = rm.split(/\r?\n/).find((l) => l.startsWith(`| ${partialId} |`));
  assert.ok(row && row.endsWith('| Partial |'), `Expected ${partialId} to be Partial in requirement-mapping.md`);
}

// Check audit-report.md BEFORE vs AFTER 85-row totals
const ar = fs.readFileSync(path.join(ROOT, 'docs', 'audit-report.md'), 'utf8');
const arRows = ar.split(/\r?\n/).filter((l) => /^\|\s*(?:[1-6](?:\.[1-5])?-\d+|8-\d+)\s*\|/.test(l));
assert.equal(arRows.length, 85, `Expected 85 BEFORE vs AFTER rows in audit-report.md, got ${arRows.length}`);
const tally = { before: {}, after: {} };
for (const r of arRows) {
  const cols = r.split('|').map((c) => c.trim());
  tally.before[cols[3]] = (tally.before[cols[3]] || 0) + 1;
  tally.after[cols[4]] = (tally.after[cols[4]] || 0) + 1;
}
assert.deepEqual(tally.before, { Implemented: 59, Partial: 24, 'Not verifiable': 2 });
assert.deepEqual(tally.after, { Implemented: 74, Partial: 10, 'Not verifiable': 1 });

console.log('PASS | Stage 7: human-action templates, legal citations, Gazette caveats, requirement-mapping, and 85-row audit-report math verified');
