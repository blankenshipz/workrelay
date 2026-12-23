// WORKRELAY_TEST_TMP: where the suites put their fixtures instead of the worktree.
import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { privateTmpdir } from './support/private_tmp.mjs';

const helper = new URL('./support/private_tmp.mjs', import.meta.url).href;
// A new process each time: the helper remembers its answer.
function run(value) {
  const env = { ...process.env, WORKRELAY_TEST_TMP: value };
  if (value === undefined) delete env.WORKRELAY_TEST_TMP;
  return spawnSync(process.execPath, ['--input-type=module', '-e',
    `import { privateTmpdir, fixtureParent } from ${JSON.stringify(helper)}; console.log(JSON.stringify([fixtureParent('/default'), privateTmpdir()]));`],
  { env, encoding: 'utf8' });
}

test('WORKRELAY_TEST_TMP: a private directory is used, an unsafe one fails fast', async t => {
  const dir = await fs.realpath(await fs.mkdtemp(join(privateTmpdir(), 'test-tmp-')));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  await fs.chmod(dir, 0o700);
  for (const value of [dir, dir + '/']) assert.deepEqual(JSON.parse(run(value).stdout), [dir, dir]);
  assert.equal(JSON.parse(run(undefined).stdout)[0], '/default', 'unset: each fixture keeps its own default');

  const open = join(dir, 'open'), link = join(dir, 'link'), file = join(dir, 'file');
  await fs.mkdir(join(open, 'inner'), { recursive: true }); await fs.chmod(open, 0o777);
  await fs.symlink(dir, link); await fs.writeFile(file, '');
  for (const value of ['', '.', 'relative/dir', open, join(open, 'inner'), link, link + '/', file, join(dir, 'missing')]) {
    const result = run(value);
    assert.equal(result.status, 1, value);
    assert.match(result.stderr, /WORKRELAY_TEST_TMP must be an existing absolute directory/, value);
  }
  assert.deepEqual(await fs.readdir(dir).then(names => names.sort()), ['file', 'link', 'open'], 'a missing directory is not created');
});

test('WORKRELAY_TEST_TMP=/tmp is refused where /tmp is world-writable', async t => {
  if (!((await fs.stat('/tmp')).mode & 0o002)) return t.skip('/tmp is not world-writable here');
  assert.match(run('/tmp').stderr, /WORKRELAY_TEST_TMP must be/);
});
