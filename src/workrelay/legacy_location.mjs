import { execFileSync } from 'node:child_process';
import { lstatSync, realpathSync } from 'node:fs';
import { isAbsolute } from 'node:path';

// Fable dec8 tools H2: a legacy ledger session may follow its work into
// another git worktree of the ledger workspace's repository. Same rule as
// supervision.relocated_to_worktree; an unrelated directory never qualifies.
const worktreeCache = new Map();
function projectWorktrees(workspace) {
  if (worktreeCache.has(workspace)) return worktreeCache.get(workspace);
  let trees = new Set();
  try {
    const out = execFileSync('git', ['-C', workspace, 'worktree', 'list', '--porcelain'], { encoding: 'utf8', timeout: 5000,
      stdio: ['ignore', 'pipe', 'ignore'], env: { PATH: '/usr/bin:/bin', HOME: process.env.HOME ?? '/', GIT_CONFIG_NOSYSTEM: '1', LC_ALL: 'C' } });
    trees = new Set(out.split('\n').filter(line => line.startsWith('worktree /')).map(line => line.slice('worktree '.length)));
  } catch { /* not a repository: no worktrees */ }
  worktreeCache.set(workspace, trees);
  return trees;
}
export function legacyDirectoryOK(workspace, directory) {
  if (directory === workspace) return true;
  if (typeof directory !== 'string' || typeof workspace !== 'string' || !isAbsolute(directory) ||
      directory.split('/').some(part => part === '.' || part === '..') || directory.endsWith('/')) return false;
  try {
    const info = lstatSync(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || realpathSync(directory) !== directory) return false;
  } catch { return false; }
  const trees = projectWorktrees(workspace);
  return trees.has(workspace) && trees.has(directory);
}
