"""Legacy workrelay_start tasks whose session moved into a git worktree (Fable dec8 tools H2)."""
import gc
import json
import os
import shutil
import subprocess
import unittest
import warnings
import sys
from pathlib import Path

from workrelay import cli, supervision

# test_bridge is a sibling module: make it importable under pytest and under
# `python -m unittest tests.test_legacy_relocation` from the repo root alike.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_bridge  # noqa: E402
from test_bridge import FakeClient

REPO = Path(__file__).resolve().parents[1]
GIT_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t",
           "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, env=GIT_ENV, check=True, capture_output=True)


def repo_with_worktree(path, worktree):
    git("init", "-q", "-b", "main", str(path), cwd=path.parent)
    (path / "README").write_text("x")
    git("add", "README", cwd=path)
    git("commit", "-q", "-m", "init", cwd=path)
    git("worktree", "add", "-q", "-b", "wt", str(worktree), cwd=path)


@unittest.skipUnless(shutil.which("git"), "git required")
class LegacyRelocationTests(unittest.TestCase):
    def setUp(self):
        # Earlier suites can leave sqlite connections for the GC; collect them
        # now so their ResourceWarning cannot land in a redirected stderr.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", ResourceWarning)
            gc.collect()
        test_bridge.BridgeTests.setUp(self)

    write_config = test_bridge.BridgeTests.write_config
    run_bridge = test_bridge.BridgeTests.run_bridge
    result_fixture = test_bridge.BridgeTests.result_fixture

    def make_worktrees(self):
        root = Path(self.tmp.name)
        work = Path(self.data["directory"])
        os.rmdir(work)
        self.worktree = root / "work-wt"
        repo_with_worktree(work, self.worktree)
        self.other = root / "other-repo"
        self.other.mkdir()
        self.other_wt = root / "other-wt"
        repo_with_worktree(self.other, self.other_wt)
        self.unrelated = root / "plain"
        self.unrelated.mkdir()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", ResourceWarning)
            gc.collect()

    def move(self, sid, directory):
        FakeClient.sessions[sid]["location"]["directory"] = str(directory)

    def test_status_result_cancel_follow_session_into_worktree(self):
        self.make_worktrees()
        sid, pages, _, client = self.result_fixture()
        self.move(sid, self.worktree)
        rc, out, err = self.run_bridge("status", "--key", "result-task", "--owner", "dot-work", client_type=client)
        self.assertEqual((rc, err), (0, ""))
        status = json.loads(out)
        self.assertTrue(status["relocated"])
        self.assertTrue(status["prompt_observed"])
        self.assertNotIn(str(self.worktree), out)
        pages.append({"data": [{"id": "msg_answer", "type": "assistant", "time": {"completed": 1},
                                "content": [{"type": "text", "text": "done in worktree"}]}], "cursor": {"next": None}})
        FakeClient.sessions[sid]["outcome"] = None
        rc, out, err = self.run_bridge("result", "--key", "result-task", "--owner", "dot-work", client_type=client)
        self.assertEqual((rc, err), (0, ""))
        self.assertTrue(json.loads(out)["relocated"])
        rc, out, err = self.run_bridge("cancel", "--key", "result-task", "--owner", "dot-work", client_type=client)
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(json.loads(out)["phase"], "interrupt_acknowledged")
        self.assertTrue(json.loads(out)["relocated"])
        self.assertIn(("POST", f"/api/session/{sid}/interrupt?resume=false"), FakeClient.calls)

    def test_unrelated_directories_still_refused_with_distinct_reason(self):
        self.make_worktrees()
        sid, _, _, client = self.result_fixture()
        for target in (self.unrelated, self.other, self.other_wt, Path("/nonexistent-dir")):
            self.move(sid, target)
            before = len(FakeClient.calls)
            for command in ("status", "result", "cancel"):
                rc, out, err = self.run_bridge(command, "--key", "result-task", "--owner", "dot-work", client_type=client)
                self.assertEqual((rc, out), (2, ""), (command, target))
                self.assertEqual(json.loads(err)["reason"], "session_relocated", (command, target))
                self.assertNotIn(str(target), err)
            self.assertFalse(any("interrupt" in path or "message?" in path for _, path in FakeClient.calls[before:]))

    def test_forged_metadata_in_worktree_refused(self):
        self.make_worktrees()
        sid, _, _, client = self.result_fixture()
        self.move(sid, self.worktree)
        FakeClient.sessions[sid]["metadata"]["agentComputerBridgeOwner"] = "impostor"
        rc, _, err = self.run_bridge("status", "--key", "result-task", "--owner", "dot-work", client_type=client)
        self.assertEqual(rc, 2)
        self.assertNotIn("session_relocated", err)

    def test_not_a_repository_has_no_worktrees(self):
        work = Path(self.data["directory"])
        plain = Path(self.tmp.name) / "plain"
        plain.mkdir()
        self.assertFalse(supervision.relocated_to_worktree(str(work), str(plain)))
        self.assertEqual(supervision.project_worktrees(str(work)), set())

    def test_symlinked_worktree_path_refused(self):
        self.make_worktrees()
        link = Path(self.tmp.name) / "wt-link"
        link.symlink_to(self.worktree)
        self.assertTrue(supervision.relocated_to_worktree(self.data["directory"], str(self.worktree)))
        self.assertFalse(supervision.relocated_to_worktree(self.data["directory"], str(link)))
        self.assertFalse(supervision.relocated_to_worktree(self.data["directory"], str(self.worktree) + "/"))

    def test_transport_guard_applies_the_same_rule(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("node required")
        self.make_worktrees()
        module = (REPO / "src" / "workrelay" / "legacy_location.mjs").as_uri()
        cases = [str(self.worktree), self.data["directory"], str(self.unrelated), str(self.other_wt), "/nonexistent-dir", "relative"]
        script = (f"import {{ legacyDirectoryOK }} from {json.dumps(module)};"
                  f"const ws = {json.dumps(self.data['directory'])};"
                  f"console.log(JSON.stringify({json.dumps(cases)}.map(d => legacyDirectoryOK(ws, d))));")
        out = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, timeout=20, check=True)
        self.assertEqual(json.loads(out.stdout), [True, True, False, False, False, False])


if __name__ == "__main__":
    unittest.main()
