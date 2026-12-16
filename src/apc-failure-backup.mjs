// Shared OS backup exclusion for the canonical writers and local reader.
// Best effort, matching `failures on`; never changes logging or command results.
import { promises as fs, lstatSync } from 'node:fs';
import { execFile, execFileSync } from 'node:child_process';

const execute = args => new Promise((resolve, reject) => {
  execFile('/usr/bin/tmutil', args, { timeout: 1000 }, (error, stdout) => error ? reject(error) : resolve(stdout));
});
export async function backupStatus(root, enable = false) {
  if (process.platform !== 'darwin') return 'n/a';
  try {
    await fs.lstat(root);
    let result = await execute(['isexcluded', root]);
    if (/\[Excluded\]/u.test(result)) return 'excluded';
    if (enable) { await execute(['addexclusion', root]); result = await execute(['isexcluded', root]); }
    return /\[Excluded\]/u.test(result) ? 'excluded' : 'not excluded';
  } catch { return 'not excluded'; }
}

// Client/owner exit and pre-initialization membership writes are synchronous.
// Bound each OS command so a diagnostic cannot hang process exit.
export function backupStatusSync(root, enable = false) {
  if (process.platform !== 'darwin') return 'n/a';
  try {
    lstatSync(root);
    const run = args => execFileSync('/usr/bin/tmutil', args, { encoding: 'utf8', timeout: 1000, stdio: ['ignore', 'pipe', 'ignore'] });
    let result = run(['isexcluded', root]);
    if (/\[Excluded\]/u.test(result)) return 'excluded';
    if (enable) { run(['addexclusion', root]); result = run(['isexcluded', root]); }
    return /\[Excluded\]/u.test(result) ? 'excluded' : 'not excluded';
  } catch { return 'not excluded'; }
}
