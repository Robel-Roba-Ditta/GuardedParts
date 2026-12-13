import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const root = process.cwd();
const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'backend', 'package.json'), 'utf8'));

if (!readme.includes('npm install && npx prisma generate && npm test')) {
  throw new Error('README.md does not document npx prisma generate before npm test');
}
if (pkg.scripts?.pretest !== 'prisma generate') {
  throw new Error(`Expected backend/package.json scripts.pretest="prisma generate", got ${pkg.scripts?.pretest}`);
}

function run(cmd, args, cwd) {
  const r = process.platform === 'win32'
    ? spawnSync('cmd.exe', ['/d', '/s', '/c', cmd, ...args], { cwd, encoding: 'utf8' })
    : spawnSync(cmd, args, { cwd, encoding: 'utf8' });
  const out = `${r.stdout || ''}\n${r.stderr || ''}`;
  if (r.status !== 0) {
    throw new Error(`${cmd} ${args.join(' ')} failed (${r.status}):\n${out}`);
  }
  return out;
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gp-stage16-'));
try {
  const dstBackend = path.join(tmpDir, 'backend');
  fs.cpSync(path.join(root, 'backend'), dstBackend, {
    recursive: true,
    filter: (src) => {
      const rel = path.relative(path.join(root, 'backend'), src);
      return !rel.startsWith('node_modules') && !rel.startsWith('dist');
    },
  });
  run('npm', ['install'], dstBackend);
  run('npx', ['prisma', 'generate'], dstBackend);
  const testOut = run('npm', ['test'], dstBackend);
  if (!/Tests:\s+\d+\s+passed,\s+\d+\s+total/.test(testOut)) {
    throw new Error(`Unexpected Jest output:\n${testOut}`);
  }
  console.log('PASS | Stage 1.6: clean backend copy npm install && npx prisma generate && npm test succeeded');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
