"""Consumed-token retention and chain-expiry metadata in the private OIDC store (fake clock)."""
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent / "support"))
from private_tmp import private_tmpdir  # noqa: E402
from workrelay import oidc_store  # noqa: E402

DAY = 86400


def private_root():
    # /tmp is world-writable, which the store rightly refuses as an ancestor.
    root = Path(tempfile.mkdtemp(dir=private_tmpdir()))
    os.chmod(root, 0o700)
    return root


class RetentionTest(unittest.TestCase):
    def setUp(self):
        self.root = private_root()
        self.db = oidc_store.connect(str(self.root))

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.root, ignore_errors=True)

    def run_cmd(self, now, **command):
        return oidc_store.execute(self.db, command, now=now)

    def expires(self, model, identifier):
        row = self.db.execute("SELECT expires FROM records WHERE model=? AND id=?", (model, identifier)).fetchone()
        return row[0] if row else None

    def test_consume_caps_retention_to_one_hour(self):
        now = 1_800_000_000
        self.run_cmd(now, model="RefreshToken", action="upsert", id="rt1",
                     payload={"grantId": "g1", "iat": now}, expiresIn=14 * DAY)
        self.run_cmd(now + 10, model="RefreshToken", action="consume", id="rt1")
        self.assertEqual(self.expires("RefreshToken", "rt1"), now + 10 + oidc_store.CONSUMED_RETENTION_SECONDS)
        # Already-shorter expiries are never extended.
        self.run_cmd(now, model="AuthorizationCode", action="upsert", id="c1", payload={"grantId": "g1"}, expiresIn=60)
        self.run_cmd(now + 1, model="AuthorizationCode", action="consume", id="c1")
        self.assertEqual(self.expires("AuthorizationCode", "c1"), now + 60)
        # Replay inside the window still revokes the family.
        self.run_cmd(now, model="Grant", action="upsert", id="g1", payload={"accountId": "a"}, expiresIn=90 * DAY)
        answer = self.run_cmd(now + 20, model="RefreshToken", action="consume", id="rt1")
        self.assertEqual(answer, {"error": "refresh_token_unavailable"})
        self.assertIsNone(self.expires("Grant", "g1"))

    def test_fourteen_day_chain_at_288_per_day_stays_far_below_cap(self):
        start = 1_800_000_000
        self.run_cmd(start, model="Grant", action="upsert", id="g", payload={"accountId": "a"}, expiresIn=90 * DAY)
        previous = None
        peak = 0
        for index in range(14 * 288):
            now = start + index * 300
            identifier = f"rt{index}"
            if previous:
                self.run_cmd(now, model="RefreshToken", action="consume", id=previous)
            self.run_cmd(now, model="RefreshToken", action="upsert", id=identifier,
                         payload={"grantId": "g", "iat": now}, expiresIn=14 * DAY)
            previous = identifier
            peak = max(peak, self.db.execute("SELECT count(*) FROM records").fetchone()[0])
        # ~12 consumed per hour of retention plus the head and grant, with
        # purge lag of at most a few rows: nowhere near the 4096 record cap.
        self.assertLess(peak, 40)
        self.assertLess(peak, oidc_store.MAX_RECORDS // 50)

    def test_expiry_reports_active_chain_and_grant_without_ids(self):
        now = 1_800_000_000
        self.assertEqual(self.run_cmd(now, model="RefreshToken", action="expiry"),
                         {"refresh_expires": None, "grant_expires": None, "chain": None})
        self.run_cmd(now, model="Grant", action="upsert", id="g", payload={"accountId": "a"}, expiresIn=90 * DAY)
        self.run_cmd(now, model="Grant", action="upsert", id="old", payload={"accountId": "a"}, expiresIn=20 * DAY)
        self.run_cmd(now, model="RefreshToken", action="upsert", id="stale", payload={"grantId": "old", "iat": now - 100}, expiresIn=2 * DAY)
        self.run_cmd(now, model="RefreshToken", action="upsert", id="head", payload={"grantId": "g", "iat": now}, expiresIn=14 * DAY)
        self.run_cmd(now, model="RefreshToken", action="upsert", id="used", payload={"grantId": "g", "iat": now + 5}, expiresIn=14 * DAY)
        self.run_cmd(now + 6, model="RefreshToken", action="consume", id="used")
        answer = self.run_cmd(now + 7, model="RefreshToken", action="expiry")
        chain = answer.pop("chain")
        self.assertEqual(answer, {"refresh_expires": now + 14 * DAY, "grant_expires": now + 90 * DAY})
        # Opaque, stable per grant (jitter-proof dedup key), never the grant id.
        self.assertRegex(chain, r"^[0-9a-f]{16}$")
        self.run_cmd(now + 8, model="RefreshToken", action="upsert", id="head2", payload={"grantId": "g", "iat": now + 8}, expiresIn=14 * DAY - 1)
        again = self.run_cmd(now + 9, model="RefreshToken", action="expiry")
        self.assertEqual(again["chain"], chain)
        self.assertEqual(again["refresh_expires"], now + 8 + 14 * DAY - 1)
        self.run_cmd(now + 9, model="RefreshToken", action="upsert", id="other", payload={"grantId": "old", "iat": now + 9}, expiresIn=DAY)
        self.assertNotEqual(self.run_cmd(now + 9, model="RefreshToken", action="expiry")["chain"], chain)
        self.run_cmd(now + 9, model="RefreshToken", action="destroy", id="other")
        # Missing grant: chain is unusable now.
        self.run_cmd(now + 8, model="Grant", action="destroy", id="g")
        self.assertEqual(self.run_cmd(now + 9, model="RefreshToken", action="expiry")["grant_expires"], now + 9)
        with self.assertRaises(ValueError):
            self.run_cmd(now, model="Grant", action="expiry")

    def test_expiry_chain_key_separates_chains_under_one_grant_and_survives_rotation(self):
        now = 1_800_000_000
        self.run_cmd(now, model="Grant", action="upsert", id="g", payload={"accountId": "a"}, expiresIn=90 * DAY)

        def head(identifier, iat, iiat):
            self.run_cmd(now, model="RefreshToken", action="upsert", id=identifier,
                         payload={"grantId": "g", "iat": iat, "iiat": iiat}, expiresIn=14 * DAY)
            return self.run_cmd(now, model="RefreshToken", action="expiry")["chain"]
        first = head("a1", now, now)
        self.assertEqual(head("a2", now + 5, now), first, "rotation keeps iiat, so the key")
        second = head("b1", now + 6, now + 6)
        self.assertNotEqual(second, first)
        self.assertEqual(head("a3", now + 7, now), first)

    def test_expiry_is_read_only(self):
        now = 1_800_000_000
        self.run_cmd(now, model="RefreshToken", action="upsert", id="old", payload={"grantId": "g", "iat": now}, expiresIn=10)
        statements = []
        self.db.set_trace_callback(statements.append)
        self.assertIsNone(self.run_cmd(now + 60, model="RefreshToken", action="expiry")["refresh_expires"])
        self.db.set_trace_callback(None)
        self.assertFalse([s for s in statements if not s.startswith(("SELECT", "PRAGMA", "BEGIN", "ROLLBACK"))], statements)
        self.assertNotIn("BEGIN IMMEDIATE", statements)
        self.assertIsNotNone(self.expires("RefreshToken", "old"), "the expired row is left for a writer to purge")


if __name__ == "__main__":
    unittest.main()
