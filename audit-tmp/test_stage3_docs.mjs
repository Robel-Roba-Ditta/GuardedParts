import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT } from './lib.mjs';

const br = fs.readFileSync(path.join(ROOT, 'docs', 'backup-and-recovery.md'), 'utf8');
assert.match(br, /plain HTTP/i);
assert.match(br, /13 December 2026/);
assert.match(br, /max\(31, BACKUP_KEEP_DAYS\)/);

const rm = fs.readFileSync(path.join(ROOT, 'docs', 'requirement-mapping.md'), 'utf8');
const statusOf = (id) => {
  const line = rm.split(/\r?\n/).find((l) => l.startsWith(`| ${id} |`));
  assert.ok(line, `Missing row ${id} in requirement-mapping.md`);
  return line.split('|').slice(-2, -1)[0].trim();
};
for (const tested of ['1.2-5', '1.3-1', '1.3-6', '1.5-3', '2.4-1', '2.5-2', '3-2', '3-7', '5.1-3', '5.2-1', '5.2-2', '5.3-2', '4.1-1', '4.3-1']) {
  assert.equal(statusOf(tested), 'Tested', `Expected ${tested} to be Tested`);
}
for (const partial of ['1.2-3', '4.4-1', '6.2-3', '6.3-2']) {
  assert.equal(statusOf(partial), 'Partial', `Expected ${partial} to be Partial`);
}
assert.equal(statusOf('1.2-2'), 'Not verifiable');

const pr = fs.readFileSync(path.join(ROOT, 'docs', 'pentest-report.md'), 'utf8');
for (const alert of [
  'CSP: style-src unsafe-inline',
  'Cross-Origin-Embedder-Policy Header Missing or Invalid',
  'Cross-Origin-Resource-Policy Header Missing or Invalid',
  'Modern Web Application',
  'Re-examine Cache-control Directives',
  'User Agent Fuzzer',
  'Storable but Non-Cacheable Content',
]) {
  assert.ok(pr.includes(alert), `pentest-report.md missing ZAP alert: ${alert}`);
}

const rr = fs.readFileSync(path.join(ROOT, 'docs', 'risk-register.md'), 'utf8');
assert.match(rr, /\| ID \| Risk \| L \| I \| Score \| Rating \| Treatment \/ Mitigation \| Owner \| Status \| Review date \|/);
for (const id of ['R15', 'R16', 'R17', 'R18', 'R19', 'R20', 'R21', 'R22', 'R23']) {
  assert.ok(rr.includes(`| ${id} |`), `risk-register.md missing ${id}`);
}

console.log('PASS | Stage 3: backup-and-recovery, requirement-mapping, pentest-report, and risk-register verified consistent');
