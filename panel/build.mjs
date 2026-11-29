import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = dirname(fileURLToPath(import.meta.url));
const scratch = join(root, '.tmp_esbuild');
mkdirSync(scratch, { recursive: true });
const temporary = mkdtempSync(join(scratch, 'build-'));
let status = 1;
try {
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vite/bin/vite.js'), 'build', ...process.argv.slice(2)], {
    cwd: root,
    env: { ...process.env, TEMP: temporary, TMP: temporary, TMPDIR: temporary },
    stdio: 'inherit',
  });
  if (result.error) console.error(result.error.message);
  status = result.status ?? 1;
} finally {
  if (!relative(scratch, temporary).startsWith('..')) {
    rmSync(temporary, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}
process.exitCode = status;
