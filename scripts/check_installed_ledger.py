"""Source/version and isolated installed-wheel CLI smoke, synthetic only."""
from __future__ import annotations

import argparse
import ast
import importlib.metadata
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import venv
import zipfile
from email.parser import BytesParser
from email.policy import default

DIST = "szl-ledger"
MOD = "szl_ledger"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_source(root, tag=None):
    root = Path(root)
    with (root / "pyproject.toml").open("rb") as stream:
        pp = tomllib.load(stream)
    project = pp["project"]
    require(project["name"] == DIST, "source distribution identity mismatch")
    require(project["scripts"] == {DIST: MOD + ".cli:main"}, "source console identity mismatch")
    require(pp["tool"]["szl"]["release"]["import_names"] == [MOD], "source import identity mismatch")
    literals = [ast.literal_eval(node.value) for node in ast.parse(
        (root / MOD / "__init__.py").read_text(encoding="utf-8")).body
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__version__" for t in node.targets)]
    require(literals == [project["version"]], "module/distribution version mismatch")
    if tag is not None:
        require(tag == "v" + project["version"], "tag/distribution version mismatch")
    return project["version"]


def run(args, cwd, expected=0):
    result = subprocess.run([str(a) for a in args], cwd=cwd, capture_output=True,
                            text=True, timeout=30)
    require(result.returncode == expected, "synthetic subprocess unexpected exit: " + str(result.returncode))
    return result.stdout


def smoke(dist_dir, version):
    wheels = sorted(Path(dist_dir).resolve().glob("*.whl"))
    sdists = sorted(Path(dist_dir).resolve().glob("*.tar.gz"))
    require(len(wheels) == len(sdists) == 1, "expected one source archive and wheel")
    wheel = wheels[0]
    with zipfile.ZipFile(wheel) as z:
        entries = z.namelist()
        meta = [n for n in entries if n.endswith(".dist-info/METADATA")]
        require(len(meta) == 1, "wheel METADATA missing/ambiguous")
        metadata = BytesParser(policy=default).parsebytes(z.read(meta[0]))
        require(metadata["Name"] == DIST and metadata["Version"] == version, "wheel identity mismatch")
        require({n.split("/")[0] for n in entries if not n.split("/")[0].endswith(".dist-info")} == {MOD},
                "unexpected wheel top-level content")
        require(MOD+"/cli.py" in entries, "wheel CLI absent")
    with tempfile.TemporaryDirectory() as td:
        scratch = Path(td)
        env = scratch / "venv"
        venv.EnvBuilder(with_pip=True).create(env)
        bin_dir = env / ("Scripts" if sys.platform == "win32" else "bin")
        python = bin_dir / ("python.exe" if sys.platform == "win32" else "python")
        cli = bin_dir / (DIST + ".exe" if sys.platform == "win32" else DIST)
        run([python, "-I", "-m", "pip", "install", "--no-index", "--no-deps", wheel], scratch)
        run([python, "-I", "-m", "pip", "check"], scratch)
        version_output = run([python, "-I", "-c",
            "import importlib.metadata as m, szl_ledger as p; print(m.version('szl-ledger'), p.__version__)"], scratch)
        require(version_output.split() == [version, version], "installed version mismatch")
        require(run([cli, "--version"], scratch).strip() == version, "installed console version mismatch")
        path = scratch / "synthetic.jsonl"
        run([cli, "validate", path], scratch, expected=1)
        for malformed in ('{"x":1,"x":2}', '{"x": NaN}', '{"x":1e999}', '[]'):
            run([cli, "append", path, "--type", "synthetic", "--id", "bad", "--payload", malformed],
                scratch, expected=1)
            require(not path.exists(), "malformed append created ledger")
        for identifier in ("a", "b"):
            run([cli, "append", path, "--type", "synthetic", "--id", identifier,
                 "--ts", "2000-01-01T00:00:00Z", "--payload", '{"x":1}'], scratch)
        run([cli, "validate", path], scratch)
        rows = [json.loads(x) for x in path.read_text().splitlines()]
        require(len(rows) == 2 and rows[1]["prev_sha256"] == rows[0]["record_sha256"], "installed chain mismatch")
        path.write_text(path.read_text().replace('"x":1','"x":2',1))
        before = path.read_bytes()
        run([cli, "validate", path], scratch, expected=1)
        run([cli, "append", path, "--type", "synthetic", "--id", "c", "--payload", "{}"], scratch, expected=1)
        require(path.read_bytes() == before, "tampered ledger was modified")
    print("Installed source/wheel/console identity and synthetic CLI admission: PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist-dir", required=True)
    parser.add_argument("--tag")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    version = check_source(root, args.tag)
    smoke(args.dist_dir, version)


if __name__ == "__main__":
    main()
