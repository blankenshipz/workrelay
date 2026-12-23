// The guarded transport's resume authority for a lost resume (accepted, never
// consumed by the root), through the real transport process.
import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { privateTmpdir as tmpdir } from './support/private_tmp.mjs';

const ROOT = 'ses_bridge_' + '1'.repeat(32), CHILD = 'ses_lchild', MINUTE = 60000;
const messageID = (restart, attempt = 1) => 'msg_' + createHash('sha256').update(`${restart}\0${ROOT}` + (attempt > 1 ? `\0${attempt}` : '')).digest('hex').slice(0, 32);

test('dec22 M1: the guard accepts the re-send of a lost resume, with exactly the next attempt ID', async t => {
  const dir = await fs.realpath(await fs.mkdtemp(join(tmpdir(), 'workrelay-transport-resume-')));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const workspace = join(dir, 'workspace'); await fs.mkdir(workspace);
  const session = { id: ROOT, location: { directory: workspace }, metadata: { agentComputerBridge: 'k', agentComputerBridgeOwner: 'alice' } };
  const child = { id: CHILD, parentID: ROOT, outcome: 'interrupted', time: { idle: 2000 } };
  let active = {};
  const posts = [];
  const server = createServer((req, res) => {
    let text = ''; req.on('data', chunk => { text += chunk; });
    req.on('end', () => {
      if (req.method === 'POST') posts.push(JSON.parse(text).id);
      const data = req.method === 'POST' ? { id: 'x' } : req.url === '/api/session/active' ? active : req.url.startsWith('/api/session?') ? [child] : session;
      res.end(JSON.stringify({ data }));
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
  const url = `http://127.0.0.1:${server.address().port}`;
  const db = new DatabaseSync(join(dir, 'bridge.sqlite'));
  db.exec('CREATE TABLE tasks(task_key TEXT, session_id TEXT, prompt_id TEXT, workspace TEXT, phase TEXT, owner TEXT, request_hash TEXT); CREATE TABLE feedback(task_key TEXT, prompt_id TEXT, request_hash TEXT)');
  db.prepare('INSERT INTO tasks VALUES(?,?,?,?,?,?,?)').run('k', ROOT, 'msg_' + '2'.repeat(32), workspace, 'running', 'alice', 'h');
  db.close();
  await fs.writeFile(join(dir, 'client.mjs'), `export const discover = async () => ({ url: ${JSON.stringify(url)}, auth: {} }); export const headers = () => ({});`);
  await fs.writeFile(join(dir, 'config.json'), JSON.stringify({ server: url, directory: workspace, state_dir: dir, authorized_owner: 'alice',
    client_service_module: join(dir, 'client.mjs'), service_registration: join(dir, 'service.json') }), { mode: 0o600 });
  // The latest send (restart "a") named CHILD `age` minutes ago; its marker is CHILD's current interruption.
  const record = async (age, extra = {}, more = {}) => {
    const sentAt = Date.now() - age * MINUTE;
    await fs.writeFile(join(dir, 'resume-after-restart.json'), JSON.stringify({ sent: { ...more, ['a:' + ROOT]: { message_id: 'm', children: [CHILD], sent_at: sentAt, ...extra } },
      resumed: { [ROOT]: { [CHILD]: 2000 } } }), { mode: 0o600 });
    return sentAt;
  };
  const send = (restart, attempt) => new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, [fileURLToPath(new URL('../src/workrelay/transport.mjs', import.meta.url)), join(dir, 'config.json')],
      { stdio: ['pipe', 'ignore', 'inherit'], env: { ...process.env, NODE_NO_WARNINGS: '1' } });
    proc.on('error', reject); proc.on('close', resolve);
    proc.stdin.end(JSON.stringify({ method: 'POST', path: `/api/session/${ROOT}/prompt`, resume: { restart_id: restart }, body: { id: messageID(restart, attempt),
      text: `Workrelay: the server restarted and interrupted child session(s) of this task: ${CHILD}. Re-check their state and resume or re-dispatch the interrupted work; do not repeat completed steps.` } }));
  });
  const DENIED = 3;

  await record(5);
  assert.equal(await send('b'), DENIED, 'within the limit the marker holds');
  assert.equal(await send('a', 2), DENIED, 'no early second attempt');
  await record(16);
  active = { [ROOT]: { type: 'running' } };
  assert.equal(await send('b'), DENIED, 'never a running root');
  active = {};
  assert.equal(await send('a'), DENIED, 'the lost message ID is not reused');
  assert.equal(await send('a', 3), DENIED); assert.equal(await send('b', 2), DENIED, 'a new restart starts at attempt 1');
  assert.deepEqual(posts, []);
  assert.equal(await send('a', 2), 0); assert.equal(await send('b'), 0);
  assert.deepEqual(posts, [messageID('a', 2), messageID('b')]);
  // A later attempt counts on; an older consumed send naming the child does not block it.
  await record(16, { attempt: 2 }, { ['old:' + ROOT]: { children: [CHILD], sent_at: 1500 } });
  assert.equal(await send('a', 3), 0);
  // Consumed (the root's drain ended after the send): resumed for good.
  session.time = { idle: await record(16) + 1 };
  assert.equal(await send('a', 2), DENIED); assert.equal(await send('b'), DENIED);
  session.outcome = 'succeeded';
  assert.equal(await send('b'), DENIED);
  assert.equal(posts.length, 3);
  // Cut off by another restart after the send: lost at once, with the next attempt ID only.
  session.outcome = 'interrupted';
  assert.equal(await send('b'), 0); assert.equal(posts.length, 4);
  session.time = { idle: await record(5) + 1 };
  assert.equal(await send('a'), DENIED); assert.equal(await send('a', 3), DENIED); assert.equal(posts.length, 4);
  assert.equal(await send('a', 2), 0); assert.equal(await send('b'), 0);
  assert.deepEqual(posts.slice(4), [messageID('a', 2), messageID('b')]);
  // Interrupted 3 days after the send: that resume was consumed long before.
  session.time = { idle: await record(3 * 24 * 60 + 5) + 3 * 24 * 60 * MINUTE };
  assert.equal(await send('a', 2), DENIED); assert.equal(await send('b'), DENIED);
  assert.equal(posts.length, 6);
});
