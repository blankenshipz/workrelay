"""Portable private temp root for test fixtures: the Python twin of private_tmp.mjs.

WORKRELAY_TEST_TMP when set (an existing absolute directory with a safe chain,
otherwise ValueError); else the platform temp directory when its whole chain is
owner/root-only; else a private 0700 root in this repository's tests directory.
"""
import os
from pathlib import Path
import stat
import tempfile


def _safe_chain(path):
    for chain in (Path(path), Path(os.path.realpath(path, strict=True))):
        for node in (chain, *chain.parents):
            info = os.lstat(node)
            if stat.S_ISLNK(info.st_mode):
                if info.st_uid != 0:
                    return False
            elif not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022:
                return False
    return True


def private_tmpdir():
    configured = os.environ.get("WORKRELAY_TEST_TMP")
    if configured is not None:
        try:
            safe = os.path.isabs(configured) and _safe_chain(os.path.normpath(configured))
        except OSError:
            safe = False
        if not safe:
            raise ValueError("WORKRELAY_TEST_TMP must be an existing absolute directory that no other user can write to, nor any of its parents")
        return Path(os.path.normpath(configured))
    system = os.path.abspath(tempfile.gettempdir())
    if _safe_chain(system):
        return Path(system)
    local = Path(__file__).resolve().parents[1] / ".private-tmp"
    local.mkdir(mode=0o700, exist_ok=True)
    os.chmod(local, 0o700)
    return local


def use_private_tempdir():
    """Send bare tempfile calls to WORKRELAY_TEST_TMP; does nothing when it is unset."""
    if "WORKRELAY_TEST_TMP" in os.environ:
        tempfile.tempdir = str(private_tmpdir())
