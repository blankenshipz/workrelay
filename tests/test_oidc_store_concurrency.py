"""Concurrent refresh replay is a protocol denial, never a storage failure (500)."""
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
# Sibling import: pytest adds this directory itself, `python -m unittest tests.<name>` does not.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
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

    def reason(self, command):
        process, data = store(self.root, command)
        out, err = process.communicate(data, timeout=30)
        self.assertEqual((process.returncode, out), (2, b""))
        error = json.loads(err)
        self.assertEqual(sorted(error), ["error", "reason"])
        return error["reason"]

    EXPIRY = {"model": "RefreshToken", "action": "expiry"}

    def test_expiry_answers_while_a_writer_holds_the_lock(self):
        self.call({"model": "RefreshToken", "action": "upsert", "id": "rt", "payload": {"grantId": "g", "iat": 1}, "expiresIn": 3600})
        writer = oidc_store.connect(str(self.root))
        try:
            writer.execute("BEGIN IMMEDIATE")
            began = time.monotonic()
            code, out = self.call(self.EXPIRY)
            self.assertEqual(code, 0)
            self.assertIsNotNone(json.loads(out)["refresh_expires"])
            self.assertLess(time.monotonic() - began, 3)
        finally:
            writer.close()

    def test_expiry_does_not_create_a_store(self):
        code, out = self.call(self.EXPIRY)
        self.assertEqual((code, json.loads(out)), (0, {"refresh_expires": None, "grant_expires": None, "chain": None}))
        self.assertEqual(os.listdir(self.root), [])

    def test_failures_have_a_closed_reason(self):
        find = {"model": "Grant", "action": "find", "id": "g"}
        self.assertEqual(self.call(find)[0], 0)
        database = self.root / "issuer.sqlite"
        os.chmod(self.root, 0o755)
        self.assertEqual(self.reason(self.EXPIRY), "dir_not_private")
        self.assertEqual(self.reason(find), "dir_not_private")
        os.chmod(self.root, 0o700)
        os.chmod(database, 0o644)
        self.assertEqual(self.reason(self.EXPIRY), "file_not_private")
        os.chmod(database, 0o600)
        self.assertEqual(self.reason({"model": "Grant", "action": "no-such-action"}), "invalid")
        with open(database, "r+b") as handle:  # sparse: past the write admission limit
            handle.truncate(oidc_store.WRITE_ADMISSION_BYTES + 4096)
        self.assertEqual(self.reason(self.EXPIRY), "too_large")
        self.assertEqual(self.reason(find), "too_large")
        database.write_bytes(b"not a database, and longer than one header " * 100)
        self.assertEqual(self.reason(self.EXPIRY), "invalid")

    def test_lock_contention_ends_as_busy_inside_the_budget(self):
        writer = oidc_store.connect(str(self.root))
        try:
            writer.execute("BEGIN IMMEDIATE")
            began = time.monotonic()
            with self.assertRaises(sqlite3.OperationalError) as caught:
                oidc_store.run(str(self.root), {"model": "Grant", "action": "find", "id": "g"}, budget=0.9)
            self.assertLess(time.monotonic() - began, 2)
            self.assertGreater(time.monotonic() - began, 0.5)
            self.assertEqual(oidc_store.failure_reason(caught.exception), "busy")
        finally:
            writer.close()

    def test_store_budget_is_below_the_node_kill_timer(self):
        adapter = (Path(SRC) / "workrelay" / "oidc_adapter.mjs").read_text()
        kill_ms = int(adapter.split("STORE_KILL_MS = ")[1].split(";")[0])
        self.assertLessEqual(oidc_store.BUDGET_SECONDS * 1000 + 1500, kill_ms)

    def test_module_loads_by_name_under_unittest(self):
        repo = Path(__file__).resolve().parents[1]
        result = subprocess.run([sys.executable, "-c", "import tests.test_oidc_store_concurrency"], cwd=str(repo),
                                env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
