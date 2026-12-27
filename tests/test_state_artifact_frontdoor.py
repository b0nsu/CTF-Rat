"""#153: `state artifact` is a documented front-door to the content-addressed
store, so recording evidence for a non-ELF / remote-oracle / manual solve no
longer needs the undocumented `python3 -m ratlib.artifact …` path. It exposes
put/get/verify only; it does not mint a PASS or bypass the completion gate.
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
STATE = ROOT / "bin" / "state"


class StateArtifactFrontDoorTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.chal = pathlib.Path(self.d.name)
        self.ev = self.chal / "evidence.txt"
        self.ev.write_text("manual remote-oracle solve evidence\n")
        # Keep the scope guard quiet / irrelevant: no CTF_HOME lock in the env.
        self.env = dict(os.environ)
        self.env.pop("CTF_HOME", None)
        self.env.pop("RAT_STRICT_SCOPE", None)

    def _state(self, *args):
        return subprocess.run([sys.executable, str(STATE), "--dir", str(self.chal),
                               "artifact", *args],
                              capture_output=True, text=True, env=self.env, timeout=30)

    def test_put_stores_under_dot_rat_and_get_round_trips(self):
        put = self._state("put", str(self.ev), "--kind", "manual-evidence",
                          "--media-type", "text/plain")
        self.assertEqual(put.returncode, 0, put.stderr)
        digest = json.loads(put.stdout)["digest"]
        self.assertTrue(digest.startswith("sha256:"))
        # stored in the challenge's own .rat object store, not a bare cwd dir
        obj = self.chal / ".rat" / "objects" / "sha256" / digest[7:9] / digest[9:]
        self.assertTrue(obj.is_file(), "object not stored under .rat/objects")
        got = self._state("get", digest)
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(got.stdout, self.ev.read_text())

    def test_verify_reports_ok_for_intact_object(self):
        digest = json.loads(self._state("put", str(self.ev), "--kind", "x",
                                        "--media-type", "text/plain").stdout)["digest"]
        v = self._state("verify", digest)
        self.assertEqual(v.returncode, 0, v.stderr)
        self.assertTrue(json.loads(v.stdout)["ok"])

    def test_explicit_root_is_respected(self):
        alt = self.chal / "custom-store"
        put = self._state("--root", str(alt), "put", str(self.ev),
                          "--kind", "x", "--media-type", "text/plain")
        self.assertEqual(put.returncode, 0, put.stderr)
        self.assertTrue((alt / "objects").is_dir())


if __name__ == "__main__":
    unittest.main()
