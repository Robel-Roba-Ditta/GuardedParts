import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const [, , script, ...args] = process.argv;
if (!script) {
  console.error('Usage: node scripts/run-sh.mjs <script.sh> [args...]');
  process.exit(1);
}

function resolveBash() {
  if (process.env.GIT_BASH_BIN) return process.env.GIT_BASH_BIN;
  if (process.platform !== 'win32') return 'bash';
  const candidates = [
    path.join(process.env.ProgramFiles || '', 'Git', 'bin', 'bash.exe'),
    path.join(process.env['ProgramFiles(x86)'] || '', 'Git', 'bin', 'bash.exe'),
  ].filter(Boolean);
  return candidates.find((p) => fs.existsSync(p)) ?? 'bash';
}

const r = spawnSync(resolveBash(), [script, ...args], { stdio: 'inherit' });
if (r.error) throw r.error;
process.exit(r.status ?? 1);
