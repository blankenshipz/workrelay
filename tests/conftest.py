from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "support"))
from private_tmp import use_private_tempdir  # noqa: E402

# At import time, before any test module or fixture asks for a temp directory.
use_private_tempdir()


@pytest.fixture(autouse=True)
def _no_plugin_warmup_wait(monkeypatch):
    """Keep the GUARD_PLUGIN_STATE warm-up retry path, without its real backoff.

    Tests that assert the backoff schedule pass explicit delays/sleep.
    """
    import workrelay.cli
    monkeypatch.setattr(workrelay.cli, 'PLUGIN_WARMUP_DELAYS', (0, 0, 0))
