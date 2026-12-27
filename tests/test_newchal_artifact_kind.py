"""F4: newchal must not hand a non-ELF artifact a pwntools ELF() scaffold.

Python source (.py), Python bytecode (.pyc), and genuinely unclassified data
must each produce a bounded, source-safe stub (SystemExit) instead of the
generic ELF exploit template, while a real ELF still gets the ELF scaffold.

The scaffold is exercised against a relocated ctf-home with the *real*
kernel_identity / raw_loader / wasm classifiers (so the classification path is
tested, not stubbed) and lightweight stubs for the rest of the toolchain, so
the test is independent of pwntools, angr, Ghidra, a local libc, and the
operator's active ctfguard lock.
"""
import os
import pathlib
import py_compile
import shutil
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]


class NewchalArtifactKindTests(unittest.TestCase):
    @staticmethod
    def _executable(path, source):
        path.write_text(source, encoding="utf-8")
        path.chmod(0o755)

    def _scaffold(self, artifact_name, writer):
        """Run newchal on an artifact and return (proc, exploit_text).

        *writer* receives the artifact path and writes its bytes; *artifact_name*
        is the basename newchal sees (the .py / .pyc suffix matters to the
        classifier).
        """
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            home = root / "ctf-home"
            bin_dir = home / "bin"
            module_dir = bin_dir / "ratlib"
            module_dir.mkdir(parents=True)
            (home / "solve" / "_template").mkdir(parents=True)
            (home / "solve" / "_template" / "state.md").write_text("# fixture\n")
            shutil.copy2(ROOT / "bin" / "newchal", bin_dir / "newchal")

            # Real classifiers: this is what F4 is about.
            for mod in ("kernel_identity.py", "raw_loader.py", "wasm.py", "schema.py"):
                shutil.copy2(ROOT / "bin" / "ratlib" / mod, module_dir / mod)
            # Lightweight run-manifest stub (the real one is exercised elsewhere).
            (module_dir / "run_manifest.py").write_text(
                "from pathlib import Path\n"
                "def materialize_for_solve(source, destination, **kwargs):\n"
                "    Path(destination).write_text('{}\\n')\n"
                "def read(path):\n    return {}\n",
                encoding="utf-8",
            )

            self._executable(bin_dir / "ctfguard", "#!/bin/sh\nexit 0\n")
            self._executable(bin_dir / "libcgate", "#!/bin/sh\nexit 0\n")
            # Minimal valid route-result JSON so newchal keeps scaffolding.
            route = ('{"schema":"rat.route-result/v2","signals":[],'
                     '"dimensions":{"vulnerability_surfaces":[],"program_shapes":[],'
                     '"obstacles":[],"constraints":[]},"unresolved":[],"next":[],'
                     '"capabilities":{},"leads":[],"decision":null,'
                     '"commitment":"provisional","skill":null,"diagnostics":[]}')
            self._executable(bin_dir / "rat",
                             "#!/bin/sh\necho '" + route + "'\nexit 0\n")

            artifact = root / artifact_name
            writer(artifact)
            env = os.environ.copy()
            env.update({"CTF_HOME": str(home), "ROUTE_RC": "0"})
            proc = subprocess.run(
                ["bash", str(bin_dir / "newchal"), "kind-fixture", str(artifact)],
                cwd=str(root), env=env, capture_output=True, text=True, timeout=30,
            )
            exploit = home / "solve" / "kind-fixture" / "exploit.py"
            return proc, (exploit.read_text() if exploit.exists() else "")

    def _assert_source_safe_stub(self, proc, text):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(text, "no exploit.py generated")
        # Must NOT be the ELF scaffold.
        self.assertNotIn("context.binary", text)
        self.assertNotRegex(text, r"ELF\(\"\./")
        self.assertNotIn("from pwn import", text)
        # Must be a bounded stub that refuses to run.
        self.assertIn("raise SystemExit", text)

    def test_python_source_gets_source_safe_stub(self):
        proc, text = self._scaffold(
            "service.py", lambda p: p.write_text("print('hi')\n"))
        self._assert_source_safe_stub(proc, text)
        self.assertIn("Python source", text)

    def test_python_bytecode_gets_stub_and_magic_diagnostic(self):
        def writer(p):
            src = p.with_suffix(".src.py")
            src.write_text("print('hi')\n")
            py_compile.compile(str(src), cfile=str(p))
        proc, text = self._scaffold("program.pyc", writer)
        self._assert_source_safe_stub(proc, text)
        self.assertIn("Python bytecode", text)
        # The classifier prints a pyc magic/version diagnostic on stderr.
        self.assertIn("pyc-magic:", proc.stderr)

    def test_unknown_data_gets_stub_not_elf_template(self):
        proc, text = self._scaffold(
            "blob.bin", lambda p: p.write_bytes(bytes(range(64))))
        self._assert_source_safe_stub(proc, text)
        self.assertIn("Unclassified artifact", text)

    def test_py_source_with_crlf_comment_is_not_misread_as_bytecode(self):
        # Review finding: a .py whose first line is a 2-char comment with CRLF
        # ("#x\r\n") matches the .pyc magic shape. The .py suffix must win so it
        # is classified source, not bytecode with a bogus magic diagnostic.
        proc, text = self._scaffold(
            "weird.py", lambda p: p.write_bytes(b"#x\r\nprint('hi')\n"))
        self._assert_source_safe_stub(proc, text)
        self.assertIn("Python source", text)
        self.assertNotIn("Python bytecode", text)
        self.assertNotIn("pyc-magic:", proc.stderr)

    def test_real_elf_still_gets_elf_scaffold(self):
        # Regression: a genuine ELF must keep the executable ELF scaffold.
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc required to build an ELF fixture")
        def writer(p):
            with tempfile.TemporaryDirectory() as d:
                c = pathlib.Path(d) / "a.c"
                c.write_text("int main(){return 0;}\n")
                subprocess.run([gcc, str(c), "-o", str(p)], check=True)
        proc, text = self._scaffold("toy", writer)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("context.binary", text)
        self.assertIn("from pwn import", text)


if __name__ == "__main__":
    unittest.main()
