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
if (mode === 'deaf') setInterval(() => {}, 1000);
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
                    'FAKE_PORT': str(self.port), 'WORKRELAY_START_WAIT': '2'}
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
                              capture_output=True, text=True, timeout=30)

    def supervise(self, *args, **env):
        return subprocess.run(['bash', str(SUPERVISE), *args], env={**self.env, **env},
                              capture_output=True, text=True, timeout=30)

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
        outs = [p.communicate(timeout=30) for p in procs]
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

    def test_supervise_loop_backs_off(self):
        proc = subprocess.Popen(['bash', str(SUPERVISE)], env={**self.env, 'FAKE_MODE': 'exit',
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


if __name__ == '__main__':
    unittest.main()
