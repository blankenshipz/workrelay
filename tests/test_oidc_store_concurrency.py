"""Concurrent refresh replay is a protocol denial, never a storage failure (500)."""
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from workrelay import oidc_store  # noqa: E402
from test_oidc_store_retention import private_root  # noqa: E402

SRC = str(Path(__file__).resolve().parents[1] / "src")


def store(root, command):
    return subprocess.Popen([sys.executable, "-m", "workrelay.oidc_store", str(root)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env={"PATH": "/usr/bin:/bin", "PYTHONPATH": SRC},
                            cwd=str(root)), json.dumps(command).encode()


class ConcurrencyTest(unittest.TestCase):
    def setUp(self):
        self.root = private_root()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def call(self, command):
        process, data = store(self.root, command)
        out, _ = process.communicate(data, timeout=30)
        return process.returncode, out

    def test_vanishing_wal_between_checks_is_absence_not_failure(self):
        db = oidc_store.connect(str(self.root))
        db.close()  # last connection: SQLite removes -wal/-shm
        wal = Path(str(self.root / "issuer.sqlite") + "-wal")
        real = Path.lstat

        def vanishing(path, *args, **kwargs):
            if str(path) == str(wal):
                raise FileNotFoundError(str(path))
            return real(path, *args, **kwargs)
        with mock.patch.object(Path, "lstat", vanishing), mock.patch.object(Path, "exists", lambda _p: True):
            db = oidc_store.connect(str(self.root))
            self.assertIsNone(oidc_store.execute(db, {"model": "Grant", "action": "find", "id": "g"}))
            db.close()
        self.assertIsNone(oidc_store.lstat_present(self.root / "absent"))

    def test_transient_contention_is_retried_once_without_double_consume(self):
        db = oidc_store.connect(str(self.root))
        oidc_store.execute(db, {"model": "Grant", "action": "upsert", "id": "g", "payload": {"accountId": "a"}, "expiresIn": 3600})
        oidc_store.execute(db, {"model": "RefreshToken", "action": "upsert", "id": "rt",
                                "payload": {"grantId": "g", "iat": 1}, "expiresIn": 3600})
        db.close()
        real, calls = oidc_store.execute, []

        def flaky(connection, command, now=None):
            calls.append(command["action"])
            if len(calls) == 1:
                raise sqlite3.OperationalError("database is locked")
            return real(connection, command, now)
        with mock.patch.object(oidc_store, "execute", flaky):
            answer = oidc_store.run(str(self.root), {"model": "RefreshToken", "action": "consume", "id": "rt"}, sleep=lambda _s: None)
        self.assertIsNone(answer)  # consumed exactly once, family intact
        db = oidc_store.connect(str(self.root))
        self.assertIsNotNone(oidc_store.execute(db, {"model": "Grant", "action": "find", "id": "g"}))
        db.close()
        with mock.patch.object(oidc_store, "execute", side_effect=ValueError("private issuer storage unavailable")) as failing:
            with self.assertRaises(ValueError):
                oidc_store.run(str(self.root), {"model": "Grant", "action": "find", "id": "g"}, sleep=lambda _s: None)
            self.assertEqual(failing.call_count, 1)  # policy failures are not retried

    def test_parallel_consumers_one_success_rest_replay_never_storage_error(self):
        for round_index in range(4):
            token = f"rt{round_index}"
            for command in ({"model": "Grant", "action": "upsert", "id": "g" + token, "payload": {"accountId": "a"}, "expiresIn": 3600},
                            {"model": "RefreshToken", "action": "upsert", "id": token,
                             "payload": {"grantId": "g" + token, "iat": 1}, "expiresIn": 3600}):
                self.assertEqual(self.call(command)[0], 0)
            # Interleave readers/closers so -wal/-shm are created and removed.
            started = [store(self.root, {"model": "RefreshToken", "action": "consume", "id": token}) for _ in range(6)]
            started += [store(self.root, {"model": "Grant", "action": "find", "id": "g" + token}) for _ in range(6)]
            results = []
            for process, data in started:
                out, _ = process.communicate(data, timeout=60)
                results.append((process.returncode, json.loads(out) if out.strip() else None))
            self.assertTrue(all(code == 0 for code, _ in results), results)
            consumes = [value for _, value in results[:6]]
            self.assertEqual(consumes.count(None), 1, consumes)
            self.assertEqual([v for v in consumes if v is not None], [{"error": "refresh_token_unavailable"}] * 5)


if __name__ == "__main__":
    unittest.main()
