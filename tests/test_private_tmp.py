"""WORKRELAY_TEST_TMP in the Python fixture helper (twin of test_private_tmp.mjs)."""
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent / "support"))
from private_tmp import private_tmpdir, use_private_tempdir  # noqa: E402


class PrivateTmpTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=private_tmpdir())).resolve()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def resolve(self, value):
        with mock.patch.dict(os.environ, {"WORKRELAY_TEST_TMP": str(value)}):
            return private_tmpdir()

    def test_private_directory_is_used(self):
        self.assertEqual(self.resolve(self.dir), self.dir)
        self.assertEqual(self.resolve(f"{self.dir}/"), self.dir)

    def test_unsafe_path_fails_fast(self):
        opened, link, file = self.dir / "open", self.dir / "link", self.dir / "file"
        (opened / "inner").mkdir(parents=True)
        opened.chmod(0o777)
        link.symlink_to(self.dir)
        file.touch()
        for value in ("", ".", "relative/dir", opened, opened / "inner", link, f"{link}/", file, self.dir / "missing"):
            with self.subTest(value=str(value)), self.assertRaisesRegex(ValueError, "WORKRELAY_TEST_TMP"):
                self.resolve(value)
        self.assertFalse((self.dir / "missing").exists())

    @unittest.skipUnless(os.stat("/tmp").st_mode & 0o002, "/tmp is not world-writable here")
    def test_world_writable_tmp_is_refused(self):
        with self.assertRaisesRegex(ValueError, "WORKRELAY_TEST_TMP"):
            self.resolve("/tmp")

    def test_bare_tempfile_follows_the_variable(self):
        with mock.patch.object(tempfile, "tempdir", None):
            with mock.patch.dict(os.environ, {"WORKRELAY_TEST_TMP": str(self.dir)}):
                use_private_tempdir()
                self.assertEqual(Path(tempfile.mkdtemp()).parent, self.dir)

    def test_unset_leaves_tempfile_alone(self):
        with mock.patch.object(tempfile, "tempdir", "/unchanged"), mock.patch.dict(os.environ):
            os.environ.pop("WORKRELAY_TEST_TMP", None)
            use_private_tempdir()
            self.assertEqual(tempfile.tempdir, "/unchanged")


if __name__ == "__main__":
    unittest.main()
