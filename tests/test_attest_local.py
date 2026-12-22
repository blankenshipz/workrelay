"""`workrelay attest --local`: pinned guard files on disk, no service, token or model call."""
import copy
import contextlib
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_bridge  # noqa: E402
from workrelay import cli  # noqa: E402
from workrelay.attestor import ANTHROPIC_PIN_PATHS  # noqa: E402


class AttestLocal(unittest.TestCase):
    def setUp(self):
        fixture = test_bridge.BridgeTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.root = Path(fixture.tmp.name)
        self.config = copy.deepcopy(fixture.data)
        pins = {}
        for name, relative in ANTHROPIC_PIN_PATHS.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('synthetic pinned helper')
            pins[name] = hashlib.sha256(path.read_bytes()).hexdigest()
        self.config['provider_guard_file_hashes'] = {'anthropic': pins}
        self.path = self.root / 'attest-config.json'

    def attest(self, *args, mode=0o600):
        self.path.write_text(json.dumps(self.config))
        self.path.chmod(mode)
        out, err = io.StringIO(), io.StringIO()
        refuse = mock.Mock(side_effect=AssertionError('no service access'))
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(cli, 'Client', refuse), mock.patch.object(cli, 'InstalledClient', refuse):
            code = cli.main(['--config', str(self.path), 'attest', '--local', *args])
        return code, out.getvalue(), err.getvalue()

    def test_verified_for_the_configured_and_an_explicit_provider(self):
        # Only the pins matter: a token file and a running service do not.
        self.config.pop('token_file', None)
        code, out, err = self.attest()
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(json.loads(out), {'local_pins': 'verified', 'provider': 'openai', 'guard_active': 'not_checked'})
        code, out, _ = self.attest('--provider', 'anthropic')
        self.assertEqual((code, json.loads(out)['provider']), (0, 'anthropic'))
        self.config['model'] = {'providerID': 'anthropic', 'id': 'claude-fixture'}
        self.assertEqual(json.loads(self.attest()[1])['provider'], 'anthropic')

    def test_changed_files_fail_with_the_closed_check_id(self):
        (self.root / ANTHROPIC_PIN_PATHS['quota_cache']).write_text('changed')
        self.assertEqual(self.attest()[0], 0, 'an anthropic-only file is not an openai pin')
        code, out, err = self.attest('--provider', 'anthropic')
        self.assertEqual((code, out), (2, ''))
        self.assertEqual(json.loads(err), {'error': 'local guard pins unverified', 'code': 'ATTESTATION_FAILED',
                                           'attestation_check_id': 'GUARD_IMPLEMENTATION_PIN'})
        Path(self.config['guard_entry']).write_text('changed')
        self.assertEqual(json.loads(self.attest()[2])['attestation_check_id'], 'GUARD_ENTRY_PIN')

    def test_unsafe_or_incomplete_config_is_refused(self):
        code, out, err = self.attest(mode=0o644)
        self.assertEqual((code, out), (2, ''))
        self.assertIn('permissions too broad', err)
        self.config['model'] = {'providerID': 'other'}
        self.assertEqual(self.attest()[0], 2)
        self.config['model'] = {'providerID': 'openai'}
        self.config['guard_file_hashes'] = {}
        self.assertEqual(json.loads(self.attest()[2])['attestation_check_id'], 'GUARD_PIN_CONFIG')

    def test_local_flag_is_required(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            cli.main(['--config', 'x', 'attest'])
        self.assertEqual(caught.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
