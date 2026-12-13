import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { ROOT } from './lib.mjs';

for (const dir of ['backend', 'frontend', 'tests']) {
  const cwd = path.join(ROOT, dir);
  const r = process.platform === 'win32'
    ? spawnSync('cmd.exe', ['/d', '/s', '/c', 'npm', 'audit', '--audit-level=low'], { cwd, encoding: 'utf8' })
    : spawnSync('npm', ['audit', '--audit-level=low'], { cwd, encoding: 'utf8' });
  const out = `${r.stdout || ''}\n${r.stderr || ''}`;
  assert.equal(r.status, 0, `${dir} npm audit failed:\n${out}`);
  assert.match(out, /found 0 vulnerabilities/i, `${dir} audit did not report 0 vulnerabilities:\n${out}`);
}

console.log('PASS | Stage 2.4: backend, frontend, and tests report 0 npm audit vulnerabilities across full and prod trees');
