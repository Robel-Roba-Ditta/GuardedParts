import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { ROOT, findBash } from './lib.mjs';

const out = execFileSync(findBash(), ['tests/ops.sh', '--scans'], { cwd: ROOT, encoding: 'utf8' });

const tsv = fs.readFileSync(path.join(ROOT, 'docs', 'test-results', 'ops.tsv'), 'utf8');
assert.match(tsv, /^5\.1-1\tPASS\t/m, `5.1-1 failed in ops.tsv:\n${tsv}`);
assert.match(tsv, /^5\.2-2\tPASS\t/m, `5.2-2 failed in ops.tsv:\n${tsv}`);
assert.match(tsv, /^5\.2-1\tPASS\t/m, `5.2-1 Semgrep failed in ops.tsv:\n${tsv}`);
assert.match(tsv, /^5\.1-3\tPASS\t/m, `5.1-3 Gitleaks failed in ops.tsv:\n${tsv}`);

const semgrepLog = fs.readFileSync(path.join(ROOT, 'docs', 'test-results', 'semgrep.log'), 'utf8');
assert.match(semgrepLog, /Findings:\s*0\s*\(0 blocking\)/, 'Semgrep findings != 0');

const gitleaksLog = fs.readFileSync(path.join(ROOT, 'docs', 'test-results', 'gitleaks.log'), 'utf8');
assert.match(gitleaksLog, /no leaks found/i, 'Gitleaks reported leaks');

console.log(`PASS | Stage 2.5: tests/ops.sh --scans passed (Jest, npm audit, Semgrep 0 findings, Gitleaks no leaks)\n${out.trim()}`);
