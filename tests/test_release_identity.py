"""Offline identity and canonical release-gate regression tests; no registry."""
import importlib.util
from pathlib import Path
import tempfile
from unittest import TestCase, mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]

def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

checker = load_module("ledger_installed_check", ROOT / "scripts/check_installed_ledger.py")
gate = load_module("canonical_release_gate", ROOT / ".github/scripts/szl_pypi_release_gate.py")


class ReleaseIdentityTests(TestCase):
    def test_source_name_version_import_and_strict_tag(self):
        version = checker.check_source(ROOT)
        self.assertEqual(version, "0.1.2")
        self.assertEqual(checker.check_source(ROOT, "v0.1.2"), version)
        for stale in ("v0.1.0", "v0.1.1", "main", "szl-ledger-v0.1.2"):
            with self.subTest(stale=stale), self.assertRaisesRegex(RuntimeError, "tag/distribution version mismatch"):
                checker.check_source(ROOT, stale)

    def test_actual_canonical_gate_rejects_old_tag_and_existing_version(self):
        package = {"name":"szl-ledger", "dir":str(ROOT), "environment":"pypi"}
        with tempfile.TemporaryDirectory() as d:
            scratch = Path(d)
            def fake_build(cmd, **kw):
                if cmd[1:3] == ["-m","build"]:
                    stage = Path(cmd[cmd.index("--outdir")+1])
                    with zipfile.ZipFile(stage/"szl_ledger-0.1.2-py3-none-any.whl","w") as z:
                        z.writestr("szl_ledger/__init__.py", "# synthetic metadata fixture")
                        z.writestr("szl_ledger-0.1.2.dist-info/METADATA",
                          "Name: szl-ledger\nVersion: 0.1.2\nProject-URL: Source, https://github.com/szl-holdings/szl-ledger\n")
                    (stage/"szl_ledger-0.1.2.tar.gz").write_bytes(b"synthetic")
                elif cmd[1:3] != ["-m","twine"]:
                    self.fail("unexpected operation before release rejection")
            with mock.patch.object(gate,"sh",side_effect=fake_build), mock.patch.object(gate,"pypi_versions", return_value={"0.1.2"}) as registry:
                with self.assertRaises(SystemExit):
                    gate.gate_package(package,"szl-holdings/szl-ledger","release","tag","v0.1.1",scratch/"dist")
                registry.assert_not_called()
                with self.assertRaises(SystemExit):
                    gate.gate_package(package,"szl-holdings/szl-ledger","release","tag","v0.1.2",scratch/"dist")
                registry.assert_called_once_with("szl-ledger")
                self.assertFalse((scratch/"dist").exists())
