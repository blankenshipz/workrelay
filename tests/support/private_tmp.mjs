// Portable private temp root for test fixtures.
//
// Production storage checks (issuer state, OIDC store, audit log, events)
// reject any ancestor that another principal can write. A default Linux /tmp
// (mode 1777) and some macOS TMPDIR chains are therefore unusable. Use the
// platform temp directory only when its whole literal and resolved ancestor
// chain is owner/root-only; otherwise fall back to a private 0700 root inside
// this repository's tests directory (already used by other fixtures).
//
// WORKRELAY_TEST_TMP=<absolute directory> replaces both, so that a run leaves
// nothing in the worktree. It must exist with a safe chain; anything else
// throws instead of falling back. private_tmp.py is the Python twin.
import { lstatSync, realpathSync, mkdirSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

function safeChain(path) {
  const uid = process.getuid();
  for (const chain of [path, realpathSync(path)]) {
    for (let node = chain; ; node = dirname(node)) {
      const stat = lstatSync(node);
      if (stat.isSymbolicLink()) { if (stat.uid !== 0) return false; }
      else if (!stat.isDirectory() || ![0, uid].includes(stat.uid) || (stat.mode & 0o022)) return false;
      if (node === dirname(node)) break;
    }
  }
  return true;
}

// The WORKRELAY_TEST_TMP directory, or undefined when the variable is unset.
function configuredTmpdir() {
  const value = process.env.WORKRELAY_TEST_TMP;
  if (value === undefined) return undefined;
  let safe = false;
  // resolve() first: lstat follows a symlink written with a trailing slash.
  try { safe = isAbsolute(value) && safeChain(resolve(value)); } catch { /* missing or unreadable */ }
  if (!safe) throw Error('WORKRELAY_TEST_TMP must be an existing absolute directory that no other user can write to, nor any of its parents');
  return resolve(value);
}

// For fixtures with their own default place: WORKRELAY_TEST_TMP, else `fallback`.
export const fixtureParent = fallback => configuredTmpdir() ?? fallback;

let root;
export function privateTmpdir() {
  if (root) return root;
  const configured = configuredTmpdir();
  if (configured) return (root = configured);
  const system = tmpdir();
  if (safeChain(system)) return (root = system);
  const local = join(dirname(fileURLToPath(import.meta.url)), '..', '.private-tmp');
  mkdirSync(local, { recursive: true, mode: 0o700 });
  chmodSync(local, 0o700);
  return (root = local);
}
