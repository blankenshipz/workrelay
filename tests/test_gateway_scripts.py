"""scripts/start-gateway.sh and scripts/gateway-supervise.sh against a fake mcp.mjs."""
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
START = REPO / 'scripts' / 'start-gateway.sh'
SUPERVISE = REPO / 'scripts' / 'gateway-supervise.sh'
FAKE = r"""
import net from 'node:net';
const mode = process.env.FAKE_MODE || 'listen';
if (mode === 'exit') { process.stderr.write('private MCP configuration unavailable\n'); process.exit(2); }
if (mode === 'stubborn') process.on('SIGTERM', () => {});
if (mode === 'deaf' || mode === 'stubborn') setInterval(() => {}, 1000);
else net.createServer(s => s.end()).listen(Number(process.env.FAKE_PORT), '127.0.0.1');
"""


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def listening(port):
    try:
        socket.create_connection(('127.0.0.1', port), timeout=0.5).close()
        return True
    except OSError:
        return False


@unittest.skipUnless(shutil.which('node') and Path('/proc/self/cmdline').exists(), 'node and /proc required')
class GatewayScripts(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / 'root'
        self.g = self.root / 'gateway'
        src = self.root / 'workrelay' / 'src' / 'workrelay'
        src.mkdir(parents=True)
        (src / 'mcp.mjs').write_text(FAKE)
        (self.root / 'workrelay-state').mkdir()
        self.g.mkdir()
        for d in (self.root, self.g, self.root / 'workrelay-state'):
            d.chmod(0o700)
        (self.g / 'mcp.json').write_text('{}')
        (self.g / 'mcp.json').chmod(0o600)
        shutil.copy(START, self.g / 'start-gateway.sh')
        self.port = free_port()
        self.env = {**os.environ, 'WORKRELAY_ROOT': str(self.root), 'WORKRELAY_GATEWAY_PORT': str(self.port),
                    'FAKE_PORT': str(self.port), 'WORKRELAY_START_WAIT': '45'}  # polls: only a slow host waits
        self.extra = []

    def tearDown(self):
        pid = self.pid()
        for p in ([pid] if pid else []) + self.extra:
            try:
                os.kill(p, signal.SIGKILL)
            except OSError:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def pid(self):
        try:
            return int((self.g / 'gateway.pid').read_text().strip())
        except (OSError, ValueError):
            return None

    def start(self, **env):
        return subprocess.run(['bash', str(self.g / 'start-gateway.sh')], env={**self.env, **env},
                              capture_output=True, text=True, timeout=90)

    def supervise(self, *args, **env):
        return subprocess.run(['bash', str(SUPERVISE), *args], env={**self.env, **env},
                              capture_output=True, text=True, timeout=90)

    def test_start_then_already_running(self):
        r = self.start()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('started pid', r.stdout)
        self.assertTrue(listening(self.port))
        r2 = self.start()
        self.assertEqual(r2.returncode, 0)
        self.assertIn(f'already running pid {self.pid()}', r2.stdout)
        self.assertEqual(oct((self.g / 'gateway.log').stat().st_mode & 0o777), '0o600')

    def test_concurrent_starts_leave_one_gateway_with_pid_file(self):
        procs = [subprocess.Popen(['bash', str(self.g / 'start-gateway.sh')], env=self.env, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(3)]
        outs = [p.communicate(timeout=90) for p in procs]
        self.assertEqual([p.returncode for p in procs], [0, 0, 0], outs)
        stdout = [o for o, _ in outs]
        self.assertEqual(sum('started pid' in o for o in stdout), 1, stdout)
        pid = self.pid()
        self.assertIsNotNone(pid)
        self.assertEqual(sum(f'already running pid {pid}' in o for o in stdout), 2, stdout)
        self.assertTrue(listening(self.port))
        gateways = []
        for d in os.listdir('/proc'):
            try:
                cmd = Path(f'/proc/{d}/cmdline').read_bytes().decode(errors='replace') if d.isdigit() else ''
            except OSError:
                continue
            if 'mcp.mjs\0' + str(self.g / 'mcp.json') in cmd:
                gateways.append(int(d))
        self.assertEqual(gateways, [pid])
        self.assertEqual(oct((self.g / 'start-gateway.lock').stat().st_mode & 0o777), '0o600')

    def test_start_lock_held_is_exit_6(self):
        import fcntl
        with open(self.g / 'start-gateway.lock', 'a') as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            r = self.start(WORKRELAY_START_LOCK_WAIT='1')
        self.assertEqual(r.returncode, 6, r.stderr)
        self.assertIn('start-gateway.lock', r.stderr)
        self.assertIsNone(self.pid())

    def test_recycled_pid_is_not_already_running(self):
        other = subprocess.Popen(['sleep', '30'])
        self.extra.append(other.pid)
        (self.g / 'gateway.pid').write_text(f'{other.pid}\n')
        r = self.start()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn('already running', r.stdout)
        self.assertIn('started pid', r.stdout)
        self.assertNotEqual(self.pid(), other.pid)
        self.assertIn('stale pid file', (self.g / 'gateway.log').read_text())

    def test_pid_of_another_command_naming_our_files_is_not_the_gateway(self):
        # Mentions mcp.mjs and the config, but is not node running them.
        script = self.root / 'workrelay' / 'src' / 'workrelay' / 'mcp.mjs'
        other = subprocess.Popen(['tail', '-f', str(script), str(self.g / 'mcp.json')], stdout=subprocess.DEVNULL)
        self.extra.append(other.pid)
        (self.g / 'gateway.pid').write_text(f'{other.pid}\n')
        r = self.start()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('started pid', r.stdout)
        self.assertIsNone(other.poll(), 'the unrelated process is left alone')

    def test_pid_of_a_gateway_with_another_config_is_not_ours(self):
        config = self.g / 'mcp.json.other'
        config.write_text('{}')
        other = subprocess.Popen(['node', str(self.root / 'workrelay/src/workrelay/mcp.mjs'), str(config)],
                                 env={**self.env, 'FAKE_MODE': 'deaf'})
        self.extra.append(other.pid)
        (self.g / 'gateway.pid').write_text(f'{other.pid}\n')
        r = self.start()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('started pid', r.stdout)

    def test_default_start_wait_is_15_seconds(self):
        self.assertIn('WAIT=${WORKRELAY_START_WAIT:-15}', START.read_text())

    def test_invalid_start_waits_mean_the_default(self):
        r = self.start(WORKRELAY_START_WAIT='15s', WORKRELAY_START_LOCK_WAIT='5s')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(listening(self.port))
        warning = 'invalid setting ignored, using: WORKRELAY_START_WAIT=15 WORKRELAY_START_LOCK_WAIT=25\n'
        self.assertEqual(r.stderr, f'WARNING: {warning}')  # all of it, so no rejected value
        log = (self.g / 'gateway.log').read_text()
        self.assertEqual(log.count(warning), 1, log)
        self.assertNotIn('5s', log)

    def assert_port_refused(self, r, log, prefix=''):
        # The whole output and log line, so the rejected value is in neither.
        self.assertEqual((r.returncode, r.stdout, r.stderr),
                         (2, '', 'ERROR: WORKRELAY_GATEWAY_PORT must be a whole number from 1 to 65535\n'))
        self.assertEqual(log.read_text().splitlines()[-1].split(' ', 1)[1],
                         f'{prefix}invalid WORKRELAY_GATEWAY_PORT; nothing done')

    def test_invalid_port_leaves_a_live_gateway_alone(self):
        self.assertEqual(self.start().returncode, 0)
        pid, log = self.pid(), self.g / 'supervise.log'
        for args in (('--once',), ()):
            for port in ('49380x', 'abc', '0', '65536'):
                with self.subTest(args=args, port=port):
                    log.unlink(missing_ok=True)
                    self.assert_port_refused(self.supervise(*args, WORKRELAY_GATEWAY_PORT=port), log)
                    self.assertEqual(len(log.read_text().splitlines()), 1)
                    self.assertEqual(self.pid(), pid)
                    self.assertEqual(self.gateways(), [pid])
                    self.assertTrue(listening(self.port))

    def test_start_refuses_an_invalid_port(self):
        self.root.chmod(0o755)
        for port in ('49380x', 'abc', '0', '65536', '049380'):
            with self.subTest(port=port):
                r = self.start(WORKRELAY_GATEWAY_PORT=port, WORKRELAY_REPAIR_MODES='1')
                self.assert_port_refused(r, self.g / 'gateway.log', 'start-gateway: ')
                self.assertFalse((self.g / 'gateway.pid').exists())
                self.assertEqual(self.gateways(), [])
        self.assertEqual(self.mode(self.root), 0o755, 'refused before the mode repair')
        self.assertFalse((self.g / 'start-gateway.lock').exists())

    def test_supervise_rejects_unknown_arguments(self):
        for args in (('--onec',), ('--help',), ('--once', 'extra')):
            with self.subTest(args=args):
                r = self.supervise(*args)
                self.assertEqual((r.returncode, r.stdout, r.stderr), (2, '', 'usage: gateway-supervise.sh [--once]\n'))
                self.assertFalse((self.g / 'supervise.log').exists())
                self.assertIsNone(self.pid())

    def loosen(self):
        """The modes a restore leaves behind."""
        issuer = self.g / 'issuer'
        issuer.mkdir()
        files = [self.g / 'mcp.json', issuer / 'issuer.json', issuer / 'issuer.sqlite', issuer / 'issuer.sqlite-wal',
                 self.root / 'workrelay-state' / 'state.json', self.g / 'gateway.log']
        for f in files:
            f.write_text(f.read_text() if f.exists() else '{}')
            f.chmod(0o644)
        dirs = [self.root, self.g, issuer, self.root / 'workrelay-state']
        for d in dirs:
            d.chmod(0o755)
        return dirs, files

    @staticmethod
    def mode(path):
        return path.lstat().st_mode & 0o777

    def test_modes_are_not_repaired_unless_asked(self):
        dirs, files = self.loosen()
        r = self.start()
        self.assertEqual(r.returncode, 3)
        self.assertEqual({self.mode(d) for d in dirs}, {0o755})
        self.assertEqual({self.mode(f) for f in files}, {0o644})

    def test_repair_tightens_private_paths_and_logs_each(self):
        dirs, files = self.loosen()
        r = self.start(WORKRELAY_REPAIR_MODES='1')
        self.assertEqual(r.returncode, 0, r.stderr)
        log = (self.g / 'gateway.log').read_text()
        for path, mode, old in [(d, 0o700, 755) for d in dirs] + [(f, 0o600, 644) for f in files]:
            self.assertEqual(oct(self.mode(path)), oct(mode), path)
            self.assertIn(f'repaired mode: {path} (was {old})', log)
        # Nothing left to repair: no further lines.
        self.assertEqual(self.start(WORKRELAY_REPAIR_MODES='1').returncode, 0)
        self.assertEqual((self.g / 'gateway.log').read_text().count('repaired mode'), log.count('repaired mode'))

    def test_repair_never_loosens_and_never_follows_symlinks(self):
        secrets = self.g / 'secrets'
        secrets.mkdir(mode=0o700)
        strict = secrets / 'strict.json'
        strict.write_text('{}')
        strict.chmod(0o400)
        outside = self.tmp / 'outside.json'
        outside.write_text('{}')
        outside.chmod(0o644)
        outside_dir = self.tmp / 'outside-dir'
        outside_dir.mkdir()
        outside_dir.chmod(0o755)
        behind = outside_dir / 'behind.json'
        behind.write_text('{}')
        behind.chmod(0o644)
        (self.root / 'workrelay-state' / 'link.json').symlink_to(outside)
        (self.g / 'managed').symlink_to(outside_dir)
        r = self.start(WORKRELAY_REPAIR_MODES='1')
        self.assertEqual(r.returncode, 3, 'a symlinked private path is still refused')
        self.assertEqual(oct(self.mode(strict)), '0o400')
        self.assertEqual(oct(self.mode(outside)), '0o644')
        self.assertEqual(oct(self.mode(outside_dir)), '0o755')
        self.assertEqual(oct(self.mode(behind)), '0o644')

    def test_immediate_exit_is_failure(self):
        r = self.start(FAKE_MODE='exit')
        self.assertEqual(r.returncode, 4)
        self.assertNotIn('started', r.stdout)
        self.assertIn('exited at startup', r.stderr)
        self.assertFalse((self.g / 'gateway.pid').exists())

    def test_never_listening_is_failure(self):
        r = self.start(FAKE_MODE='deaf', WORKRELAY_START_WAIT='1')
        self.assertEqual(r.returncode, 4)
        self.assertIn('did not listen', r.stderr)
        self.assertFalse((self.g / 'gateway.pid').exists())

    def gateways(self):
        """Every live process naming our config last (wrappers included)."""
        found = []
        for d in os.listdir('/proc'):
            try:
                cmd = Path(f'/proc/{d}/cmdline').read_bytes() if d.isdigit() else b''
            except OSError:
                continue
            if cmd.endswith(b'mcp.mjs\0' + os.fsencode(self.g / 'mcp.json') + b'\0'):
                found.append(int(d))
        return found

    def test_start_timeout_leaves_no_process_behind(self):
        r = self.start(FAKE_MODE='deaf', WORKRELAY_START_WAIT='1')
        self.assertEqual(r.returncode, 4)
        self.assertIn('; stopped', r.stderr)
        self.assertEqual(self.gateways(), [])
        # One that ignores SIGTERM is killed before the pid file goes.
        r = self.start(FAKE_MODE='stubborn', WORKRELAY_START_WAIT='6')  # time to install its handler
        self.extra += self.gateways()
        self.assertEqual(r.returncode, 4)
        self.assertIn('killed (ignored SIGTERM)', r.stderr)
        self.assertEqual(self.extra, [], 'no orphan gateway')
        self.assertFalse((self.g / 'gateway.pid').exists())
        self.assertIn('killed (ignored SIGTERM)', (self.g / 'gateway.log').read_text())
        self.assertEqual(self.start().returncode, 0, 'the next start is not blocked')

    def wrapper(self, name='node-wrapper', shebang='#!/bin/bash'):
        path = self.tmp / name
        path.write_text(f'{shebang}\nnode "$@"\nexit $?\n')  # no exec: the shell stays
        path.chmod(0o700)
        return str(path)

    def test_non_exec_node_wrapper_is_recognised_and_stopped_whole(self):
        for shebang in ('#!/bin/bash', '#!/bin/sh', '#!/usr/bin/env bash'):
            with self.subTest(shebang=shebang):
                node = self.wrapper(shebang=shebang)
                r = self.start(WORKRELAY_NODE=node)
                self.assertEqual(r.returncode, 0, r.stderr)
                pid = self.pid()
                self.extra += self.gateways()
                self.assertEqual(len(self.gateways()), 2, 'the shell and its node child')
                self.assertIn(f'already running pid {pid}', self.start(WORKRELAY_NODE=node).stdout)
                self.assertEqual(self.supervise('--once', WORKRELAY_NODE=node).returncode, 0)
                self.assertEqual(self.pid(), pid, 'healthy: not restarted')
                os.killpg(pid, signal.SIGKILL)
                time.sleep(0.3)
        # Startup timeout: the node child goes too, not only the shell.
        for mode in ('deaf', 'stubborn'):
            r = self.start(WORKRELAY_NODE=self.wrapper(), FAKE_MODE=mode, WORKRELAY_START_WAIT='6')
            self.extra += self.gateways()
            self.assertEqual(r.returncode, 4)
            self.assertEqual(self.gateways(), [], mode)

    def test_wrapper_found_on_path_is_recognised(self):
        self.wrapper('my-node')
        env = {'WORKRELAY_NODE': 'my-node', 'PATH': f'{self.tmp}:{os.environ["PATH"]}'}
        self.assertEqual(self.start(**env).returncode, 0)
        self.extra += self.gateways()
        self.assertIn('already running', self.start(**env).stdout)

    def test_supervisor_stops_a_deaf_wrapped_gateway_with_its_child(self):
        node = self.wrapper()
        argv = [node, 'src/workrelay/mcp.mjs', str(self.g / 'mcp.json')]
        old = subprocess.Popen(argv, cwd=self.root / 'workrelay', env={**self.env, 'FAKE_MODE': 'stubborn'}, start_new_session=True)
        for _ in range(100):
            if len(self.gateways()) == 2:
                break
            time.sleep(0.1)
        time.sleep(3)  # let node install its SIGTERM handler
        before = self.gateways()
        self.extra += before
        self.assertEqual(len(before), 2)
        (self.g / 'gateway.pid').write_text(f'{old.pid}\n')
        r = self.supervise('--once', WORKRELAY_NODE=node)
        old.wait(timeout=5)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('reason=not_listening', (self.g / 'supervise.log').read_text())
        self.extra += self.gateways()
        self.assertFalse(set(before) & set(self.gateways()))
        self.assertTrue(listening(self.port))

    def test_shell_running_another_script_is_not_the_gateway(self):
        # Same trailing arguments, but the script is not our WORKRELAY_NODE.
        other = subprocess.Popen(['bash', self.wrapper('other-wrapper'), 'src/workrelay/mcp.mjs', str(self.g / 'mcp.json')],
                                 cwd=self.root / 'workrelay', env={**self.env, 'FAKE_MODE': 'deaf'}, start_new_session=True)
        # Our wrapper named by something that is not a shell.
        tail = subprocess.Popen(['tail', '-f', self.wrapper(), 'src/workrelay/mcp.mjs', str(self.g / 'mcp.json')],
                                cwd=self.root / 'workrelay', stdout=subprocess.DEVNULL, start_new_session=True)
        self.extra += [other.pid, tail.pid]
        try:
            for proc in (other, tail):
                (self.g / 'gateway.pid').write_text(f'{proc.pid}\n')
                r = self.start(WORKRELAY_NODE=self.wrapper())
                self.extra += self.gateways()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn('started pid', r.stdout)
                self.assertIsNone(proc.poll(), 'left alone')
                os.killpg(self.pid(), signal.SIGKILL)
                time.sleep(0.3)
        finally:
            for proc in (other, tail):
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()

    def test_both_scripts_share_the_same_process_checks(self):
        def functions(path):
            text = path.read_text()
            return text[text.index('is_gateway() {'):text.index('listening() {')]
        self.assertEqual(functions(START), functions(SUPERVISE))
        for name in ('is_gateway() {', 'proc_start() {', 'stop_gateway() {'):
            self.assertIn(name, functions(START))

    def harness(self, body, *args):
        """Run ``body`` in bash with the scripts' process functions defined."""
        text = START.read_text()
        functions = text[text.index('is_gateway() {'):text.index('listening() {')]
        script = f'set -u\nNODE=node\nCONFIG={self.g}/mcp.json\n{functions}\n{body}\n'
        return subprocess.run(['bash', '-c', script, 'harness', *map(str, args)], capture_output=True, text=True, timeout=30)

    def ignoring_term(self):
        proc = subprocess.Popen(['bash', '-c', 'trap "" TERM; echo ready; while :; do sleep 0.2; done'],
                                stdout=subprocess.PIPE, text=True, start_new_session=True)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        self.assertEqual(proc.stdout.readline(), 'ready\n')
        return proc

    def test_reused_pid_is_not_killed(self):
        proc = self.ignoring_term()
        # Another start time at every call, as if the pid had been reused. (A
        # file counts the calls: each one runs in a subshell.)
        calls = self.tmp / 'calls'
        r = self.harness(f'proc_start() {{ echo x >> "{calls}"; wc -l < "{calls}"; }}\nstop_gateway "$1"', proc.pid)
        self.assertEqual((r.returncode, r.stderr), (0, ''))
        self.assertEqual(calls.read_text().count('x'), 2, 'on entry and before kill -9')
        self.assertIsNone(proc.poll(), 'the other process survives')
        # The same process is still killed.
        self.assertEqual(self.harness('stop_gateway "$1"', proc.pid).returncode, 1)
        self.assertEqual(proc.wait(timeout=5), -signal.SIGKILL)

    def test_proc_start_reads_past_a_command_name_with_parentheses(self):
        sleep = self.tmp / 'a) R 1 (b c'
        shutil.copy(shutil.which('sleep'), sleep)
        proc = subprocess.Popen([str(sleep), '30'])
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        stat = Path(f'/proc/{proc.pid}/stat').read_text()
        self.assertIn('(a) R 1 (b c)', stat)
        r = self.harness('proc_start "$1"', proc.pid)
        self.assertEqual(r.stdout.strip(), stat[stat.rindex(')') + 2:].split()[19])
        proc.kill()
        proc.wait()
        r = self.harness('proc_start "$1"', proc.pid)
        self.assertEqual((r.returncode, r.stdout), (1, ''))

    def test_repair_does_not_go_through_a_symlinked_ancestor(self):
        dirs, files = self.loosen()
        alias = self.tmp / 'alias'
        alias.symlink_to(self.tmp)
        for root in (f'{alias}/root', f'{alias}/root/', f'{alias}//root'):
            r = self.start(WORKRELAY_REPAIR_MODES='1', WORKRELAY_ROOT=root)
            self.assertEqual(r.returncode, 3, 'loose modes are still refused')
            self.assertIn(f'not repaired: {alias} is a symlink', r.stderr)
        # A symlinked root itself, also when written with trailing slashes,
        # and a symlinked gateway directory.
        link = self.tmp / 'link'
        link.symlink_to(self.root)
        for env in ({'WORKRELAY_ROOT': str(link)}, {'WORKRELAY_ROOT': f'{link}/'},
                    {'WORKRELAY_ROOT': f'{link}//'}, {'WORKRELAY_ROOT': f'{link}///'},
                    {'WORKRELAY_GATEWAY_DIR': f'{link}/gateway', 'WORKRELAY_ROOT': str(link)}):
            self.assertEqual(self.start(WORKRELAY_REPAIR_MODES='1', **env).returncode, 3)
        self.assertEqual({self.mode(d) for d in dirs}, {0o755}, 'nothing behind a link was changed')
        self.assertEqual({self.mode(f) for f in files}, {0o644})
        # Private already: a symlinked ancestor alone does not stop a start.
        self.assertEqual(self.start(WORKRELAY_REPAIR_MODES='1').returncode, 0)
        os.kill(self.pid(), signal.SIGKILL)
        time.sleep(0.3)
        r = self.start(WORKRELAY_REPAIR_MODES='1', WORKRELAY_ROOT=f'{alias}/root')
        self.assertEqual((r.returncode, r.stderr), (0, ''))

    def test_port_taken_by_other_process(self):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('127.0.0.1', self.port))
            s.listen()
            r = self.start()
        self.assertEqual(r.returncode, 5)

    def test_sensitive_file_modes(self):
        (self.g / 'mcp.json').chmod(0o644)
        r = self.start()
        self.assertEqual(r.returncode, 3)
        self.assertIn('needs 0600', r.stderr)
        (self.g / 'mcp.json').chmod(0o600)
        (self.g / 'secrets').mkdir(mode=0o700)
        (self.g / 'secrets' / 'notify.json').write_text('{}')
        (self.g / 'secrets' / 'notify.json').chmod(0o640)
        r = self.start()
        self.assertEqual(r.returncode, 3)
        self.assertIn('notify.json is mode 640', r.stderr)
        self.assertNotIn('{}', r.stderr)

    def test_supervise_once_restarts_and_alerts(self):
        alerts = self.tmp / 'alerts.txt'
        hook = self.tmp / 'alert.sh'
        hook.write_text(f'#!/bin/sh\necho "$1" >> {alerts}\n')
        hook.chmod(0o700)
        r = self.supervise('--once', WORKRELAY_SUPERVISE_ALERT=str(hook))
        self.assertEqual(r.returncode, 0, r.stderr)
        log = (self.g / 'supervise.log').read_text()
        self.assertIn('restart reason=not_running result=ok', log)
        self.assertTrue(listening(self.port))
        self.assertIn('restarted', alerts.read_text())
        # Healthy: no restart, no new line.
        r = self.supervise('--once')
        self.assertEqual(r.returncode, 0)
        self.assertEqual((self.g / 'supervise.log').read_text(), log)
        # Killed gateway is restarted with a new pid.
        old = self.pid()
        os.kill(old, signal.SIGKILL)
        time.sleep(0.3)
        r = self.supervise('--once')
        self.assertEqual(r.returncode, 0)
        self.assertNotEqual(self.pid(), old)
        self.assertEqual((self.g / 'supervise.log').read_text().count('result=ok'), 2)

    def test_supervise_once_failed_start(self):
        r = self.supervise('--once', FAKE_MODE='exit')
        self.assertEqual(r.returncode, 1)
        self.assertIn('result=failed exit=4', (self.g / 'supervise.log').read_text())

    def alert_hook(self):
        alerts = self.tmp / 'alerts.txt'
        hook = self.tmp / 'alert.sh'
        hook.write_text(f'#!/bin/sh\necho "$1" >> {alerts}\n')
        hook.chmod(0o700)
        return str(hook), lambda: alerts.read_text().splitlines() if alerts.exists() else []

    def test_supervise_repairs_modes_before_starting(self):
        dirs, _ = self.loosen()
        r = self.supervise('--once')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(listening(self.port))
        self.assertEqual({self.mode(d) for d in dirs}, {0o700})

    def test_supervise_alerts_once_per_state_change(self):
        hook, alerts = self.alert_hook()
        for _ in range(3):  # separate processes, as from cron
            self.assertEqual(self.supervise('--once', FAKE_MODE='exit', WORKRELAY_SUPERVISE_ALERT=hook).returncode, 1)
        self.assertEqual(len(alerts()), 1, alerts())
        self.assertIn('FAILED', alerts()[0])
        self.assertEqual((self.g / 'supervise.log').read_text().count('result=failed'), 3, 'every attempt is logged')
        self.assertEqual(self.supervise('--once', WORKRELAY_SUPERVISE_ALERT=hook).returncode, 0)
        self.assertEqual(len(alerts()), 2)
        self.assertIn('restarted', alerts()[1])
        self.assertEqual(self.supervise('--once', WORKRELAY_SUPERVISE_ALERT=hook).returncode, 0)
        self.assertEqual(len(alerts()), 2, 'healthy: nothing new')
        # A later failure is news again, and so is a recovery made by someone else.
        os.kill(self.pid(), signal.SIGKILL)
        time.sleep(0.3)
        self.supervise('--once', FAKE_MODE='exit', WORKRELAY_SUPERVISE_ALERT=hook)
        self.assertEqual(len(alerts()), 3)
        self.assertEqual(self.start().returncode, 0)
        for _ in range(2):
            self.assertEqual(self.supervise('--once', WORKRELAY_SUPERVISE_ALERT=hook).returncode, 0)
        self.assertEqual(len(alerts()), 4)
        self.assertIn('running again', alerts()[3])

    def test_supervise_alert_command_is_time_limited(self):
        hook = self.tmp / 'alert.sh'
        hook.write_text('#!/bin/sh\nsleep 30\n')
        hook.chmod(0o700)
        self.assertEqual(self.start().returncode, 0)
        # The gateway is up, so only the "running again" alert takes time.
        (self.g / 'supervise.state').write_text('failed\n')
        started = time.monotonic()
        r = self.supervise('--once', WORKRELAY_SUPERVISE_ALERT=str(hook), WORKRELAY_SUPERVISE_ALERT_TIMEOUT='1')
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(r.returncode, 0, r.stderr)
        log = (self.g / 'supervise.log').read_text()
        self.assertEqual(log.count('alert command failed: exit=124'), 1, log)
        self.assertNotIn(str(hook), log)

    def path_without_timeout(self):
        shim = self.tmp / 'bin'
        shim.mkdir()
        for directory in os.get_exec_path():
            if not os.path.isdir(directory):
                continue
            for name in os.listdir(directory):
                target, link = os.path.abspath(os.path.join(directory, name)), shim / name
                if name != 'timeout' and not link.is_symlink() and os.path.isfile(target) and os.access(target, os.X_OK):
                    link.symlink_to(target)  # the first one on PATH wins
        self.assertIsNone(shutil.which('timeout', path=str(shim)))
        return str(shim)

    def test_supervise_alerts_without_timeout_command(self):
        hook, alerts = self.alert_hook()
        path = self.path_without_timeout()
        self.assertEqual(self.start().returncode, 0)
        (self.g / 'supervise.state').write_text('failed\n')
        r = self.supervise('--once', PATH=path, WORKRELAY_SUPERVISE_ALERT=hook)
        self.assertEqual((r.returncode, r.stderr), (0, ''))
        self.assertEqual(alerts(), ['workrelay gateway is running again'])
        log = (self.g / 'supervise.log').read_text()
        self.assertEqual(log.count('alert command not time-limited: timeout not found\n'), 1, log)
        self.assertNotIn('alert command failed', log)
        self.assertNotIn(hook, log)
        # Its exit code is still logged.
        Path(hook).write_text('#!/bin/sh\nexit 7\n')
        (self.g / 'supervise.state').write_text('failed\n')
        self.assertEqual(self.supervise('--once', PATH=path, WORKRELAY_SUPERVISE_ALERT=hook).returncode, 0)
        self.assertIn('alert command failed: exit=7\n', (self.g / 'supervise.log').read_text())

    def test_supervise_alert_name_starting_with_a_dash_without_timeout(self):
        hook, alerts = self.alert_hook()
        private = self.tmp / 'dash'
        private.mkdir(mode=0o700)
        shutil.copy(hook, private / '-alert')
        path = f'{private}{os.pathsep}{self.path_without_timeout()}'
        self.assertEqual(self.start().returncode, 0)
        (self.g / 'supervise.state').write_text('failed\n')
        r = self.supervise('--once', PATH=path, WORKRELAY_SUPERVISE_ALERT='-alert')
        self.assertEqual((r.returncode, r.stderr), (0, ''))
        self.assertEqual(alerts(), ['workrelay gateway is running again'])
        log = (self.g / 'supervise.log').read_text()
        self.assertIn('alert command not time-limited: timeout not found\n', log)
        self.assertNotIn('alert command failed', log)

    def test_supervise_logs_a_missing_timeout_once_per_process(self):
        hook, alerts = self.alert_hook()
        proc = subprocess.Popen(['bash', str(SUPERVISE)], env={**self.env, 'PATH': self.path_without_timeout(),
                                'WORKRELAY_SUPERVISE_ALERT': hook, 'WORKRELAY_SUPERVISE_INTERVAL': '1'},
                                start_new_session=True)
        try:
            for count in (1, 2):  # two restarts, so two alerts from one supervisor
                deadline = time.monotonic() + 60
                while len(alerts()) < count and time.monotonic() < deadline:
                    time.sleep(0.1)
                self.assertEqual(len(alerts()), count, alerts())
                if count == 1:
                    os.kill(self.pid(), signal.SIGKILL)
        finally:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        self.assertEqual((self.g / 'supervise.log').read_text().count('not time-limited'), 1)

    def test_supervise_logs_only_failed_alert_commands(self):
        hook, alerts = self.alert_hook()
        self.assertEqual(self.start().returncode, 0)
        for value in ('5', 'abc', '0', '301', '08', ''):  # invalid values mean the default
            (self.g / 'supervise.state').write_text('failed\n')
            r = self.supervise('--once', WORKRELAY_SUPERVISE_ALERT=hook, WORKRELAY_SUPERVISE_ALERT_TIMEOUT=value)
            self.assertEqual((r.returncode, r.stderr), (0, ''))
        self.assertEqual(len(alerts()), 6)
        self.assertNotIn('alert command failed', (self.g / 'supervise.log').read_text())
        Path(hook).write_text('#!/bin/sh\nexit 7\n')
        (self.g / 'supervise.state').write_text('failed\n')
        self.assertEqual(self.supervise('--once', WORKRELAY_SUPERVISE_ALERT=hook).returncode, 0)
        self.assertIn('alert command failed: exit=7\n', (self.g / 'supervise.log').read_text())

    def test_supervise_loop_backs_off(self):
        hook, alerts = self.alert_hook()
        proc = subprocess.Popen(['bash', str(SUPERVISE)], env={**self.env, 'FAKE_MODE': 'exit',
                                'WORKRELAY_SUPERVISE_ALERT': hook,
                                'WORKRELAY_SUPERVISE_INTERVAL': '1', 'WORKRELAY_SUPERVISE_BACKOFF_MAX': '2',
                                'WORKRELAY_START_WAIT': '1'}, start_new_session=True)
        try:
            time.sleep(7)
        finally:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        log = (self.g / 'supervise.log').read_text()
        self.assertIn('supervisor started', log)
        self.assertGreaterEqual(log.count('result=failed'), 2)
        self.assertIn('next attempt in 1s', log)
        self.assertIn('next attempt in 2s', log)
        self.assertEqual(len(alerts()), 1, 'one alert for the whole outage')
        self.assertNotIn('invalid setting ignored', log)

    def test_supervise_invalid_interval_and_backoff_mean_the_default(self):
        start = self.tmp / 'failing-start.sh'
        start.write_text('#!/bin/sh\nexit 4\n')
        start.chmod(0o700)
        loops = []
        try:
            both = 'WORKRELAY_SUPERVISE_INTERVAL=60 WORKRELAY_SUPERVISE_BACKOFF_MAX=600'
            cases = [(value, '2s', both, 60) for value in ('1s', 'abc', '0', '08', '86401')] + [
                ('86400', '2s', 'WORKRELAY_SUPERVISE_BACKOFF_MAX=600', 86400),  # the upper limit is valid
                ('1s', '86400', 'WORKRELAY_SUPERVISE_INTERVAL=60', 60)]
            for i, (value, backoff, ignored, interval) in enumerate(cases):
                g = self.tmp / f'gateway-{i}'
                g.mkdir(mode=0o700)
                loops.append(((value, backoff), ignored, interval, g / 'supervise.log', subprocess.Popen(
                    ['bash', str(SUPERVISE)], start_new_session=True, text=True, stderr=subprocess.PIPE,
                    env={**self.env, 'WORKRELAY_GATEWAY_DIR': str(g), 'WORKRELAY_START_SCRIPT': str(start),
                         'WORKRELAY_SUPERVISE_INTERVAL': value, 'WORKRELAY_SUPERVISE_BACKOFF_MAX': backoff})))
            deadline = time.monotonic() + 60
            for _, _, interval, log, proc in loops:
                while time.monotonic() < deadline and proc.poll() is None and not (
                        log.exists() and f'next attempt in {interval}s' in log.read_text()):
                    time.sleep(0.1)
            time.sleep(0.5)  # a loop that cannot sleep would exit or log again by now
            for value, ignored, interval, log, proc in loops:
                with self.subTest(value=value):
                    self.assertIsNone(proc.poll(), 'still supervising')
                    # The whole log, so the rejected value is nowhere in it.
                    self.assertEqual([line.split(' ', 1)[1].rstrip() for line in log.read_text().splitlines()], [
                        f'invalid setting ignored, using: {ignored}',
                        f'supervisor started interval={interval}s port={self.port}',
                        'restart reason=not_running result=failed exit=4:',
                        f'next attempt in {interval}s'])
        finally:
            for *_, proc in loops:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass  # it had exited, which the assertions report
            errors = [(value, proc.communicate()[1]) for value, *_, proc in loops]
        self.assertEqual(errors, [(value, '') for value, *_ in loops])

    def test_supervise_once_ignores_invalid_loop_settings(self):
        self.assertEqual(self.start().returncode, 0)
        r = self.supervise('--once', WORKRELAY_SUPERVISE_INTERVAL='1s', WORKRELAY_SUPERVISE_BACKOFF_MAX='2s',
                           WORKRELAY_SUPERVISE_DEAF_CHECKS='abc')
        self.assertEqual((r.returncode, r.stderr), (0, ''))
        self.assertFalse((self.g / 'supervise.log').exists())

    def test_supervise_invalid_deaf_checks_do_not_restart_at_the_first_failed_check(self):
        start = self.tmp / 'stub-start.sh'
        start.write_text('#!/bin/sh\nexit 0\n')
        start.chmod(0o700)
        log = self.g / 'supervise.log'
        proc = None
        deaf = subprocess.Popen(['node', str(self.root / 'workrelay/src/workrelay/mcp.mjs'), str(self.g / 'mcp.json')],
                                env={**self.env, 'FAKE_MODE': 'deaf'})
        try:
            (self.g / 'gateway.pid').write_text(f'{deaf.pid}\n')
            proc = subprocess.Popen(['bash', str(SUPERVISE)], start_new_session=True,
                                    env={**self.env, 'WORKRELAY_START_SCRIPT': str(start),
                                         'WORKRELAY_SUPERVISE_INTERVAL': '3', 'WORKRELAY_SUPERVISE_DEAF_CHECKS': 'abc'})
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline and not (log.exists() and 'restart reason=' in log.read_text()):
                deaf.poll()  # reap it at once: a zombie would delay the restart line by itself
                time.sleep(0.1)
        finally:
            if proc:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            deaf.kill()
            deaf.wait()
            (self.g / 'gateway.pid').write_text('')  # reaped: tearDown must not signal that pid
        lines = log.read_text().splitlines()
        self.assertIn('invalid setting ignored, using: WORKRELAY_SUPERVISE_DEAF_CHECKS=2', lines[0])
        self.assertNotIn('abc', log.read_text())

        def at(text):
            line = next((entry for entry in lines if text in entry), None)
            self.assertIsNotNone(line, lines)
            return time.mktime(time.strptime(line.split(' ', 1)[0], '%Y-%m-%dT%H:%M:%SZ'))
        self.assertGreaterEqual(at('restart reason=not_listening') - at('supervisor started'), 2, lines)


if __name__ == '__main__':
    unittest.main()
