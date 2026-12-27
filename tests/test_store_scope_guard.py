"""The artifact/STATE store defaults to $CWD/.rat, so running a tool from the
wrong directory while a challenge is locked scatters a fresh .rat there. The
scope guard warns (or, under RAT_STRICT_SCOPE=1, refuses) before creating such a
misplaced store, without touching an established store or an unlocked session.
"""
import io
import json
import os
import pathlib
import sys
import unittest
from contextlib import redirect_stderr

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "bin"))

import ratlib.artifact as artifact


class StoreScopeGuardTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = pathlib.Path(self._tmp.name)
        self.home = self.root / "home"
        (self.home / "solve" / "chalA").mkdir(parents=True)
        artifact._scope_warned.clear()
        self._env = dict(os.environ)
        os.environ["CTF_HOME"] = str(self.home)
        os.environ.pop("RAT_STRICT_SCOPE", None)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(self._env)))

    def _lock(self, chal="chalA"):
        (self.home / "ACTIVE.json").write_text(
            json.dumps({"chal": chal, "started_at": 1, "targets": []}))

    def _warn(self, store_dir):
        buf = io.StringIO()
        with redirect_stderr(buf):
            artifact.warn_if_misplaced_store(str(store_dir))
        return buf.getvalue()

    def test_warns_on_new_store_outside_active_challenge(self):
        self._lock()
        out = self._warn(self.root / "random" / ".rat")
        self.assertIn("[rat:scope]", out)
        self.assertIn("chalA", out)

    def test_silent_inside_active_challenge_dir(self):
        self._lock()
        self.assertEqual(self._warn(self.home / "solve" / "chalA" / ".rat"), "")

    def test_silent_for_existing_store(self):
        self._lock()
        existing = self.root / "existing" / ".rat"
        existing.mkdir(parents=True)
        self.assertEqual(self._warn(existing), "")

    def test_silent_when_no_active_lock(self):
        # No ACTIVE.json: selftests / ingest / CI are unconstrained.
        self.assertEqual(self._warn(self.root / "random" / ".rat"), "")

    def test_warns_only_once_per_root(self):
        self._lock()
        target = self.root / "random" / ".rat"
        self.assertIn("[rat:scope]", self._warn(target))
        self.assertEqual(self._warn(target), "")  # second call is quiet

    def test_strict_mode_refuses(self):
        self._lock()
        os.environ["RAT_STRICT_SCOPE"] = "1"
        with self.assertRaises(ValueError):
            artifact.warn_if_misplaced_store(str(self.root / "random" / ".rat"))


if __name__ == "__main__":
    unittest.main()
