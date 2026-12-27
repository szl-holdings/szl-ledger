"""Ledger release policy; adapted from SZL Frontier@d6ea4841, no release operation."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from zipfile import ZipFile
from szl_reproducibility_gate import PROJECT, REPO, digests

WORKFLOWS = {"ci", "gitleaks", "publish-pypi", "repo-hygiene", "sbom", "trivy"}
OWNER = "stephenlutar2-hash"
OWNER_ID = 270976497
MAX_ARCHIVE = 16 * 1024 * 1024
MANIFEST = Path("release-manifest.json")

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def hex_digest(value, length=64):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % length,value) is not None

def sha(data):
    return hashlib.sha256(data).hexdigest()

def strict(raw):
    def unique(pairs):
        out = {}
        for key,value in pairs:
            require(key not in out,"duplicate member")
            out[key]=value
        return out
    def invalid(_): raise ValueError("invalid number")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)

def api(endpoint):
    return strict(subprocess.check_output(["gh","api",f"repos/{REPO}/{endpoint}"],timeout=60))

def expected_names(version):
    require(type(version) is str and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",version),"stable version required")
    return {f"szl_ledger-{version}-py3-none-any.whl",f"szl_ledger-{version}.tar.gz"}

def validate_files(files, version):
    require(type(files) is dict and set(files)==expected_names(version)
            and all(hex_digest(d) for d in files.values()),"invalid distribution inventory")
    return files

def validate_receipts(gate,repro,source,version,files,event,ref,run_id):
    validate_files(files,version)
    require(type(gate) is list and len(gate)==1,"invalid gate envelope")
    g=gate[0]
    require(type(g) is dict and g.get("package")==PROJECT and g.get("repository")==REPO
        and g.get("source_sha")==source and g.get("version")==version and g.get("environment")=="pypi"
        and g.get("event")==event and g.get("ref")==ref and g.get("run_id")==str(run_id)
        and g.get("top_level")==["szl_ledger"] and g.get("files")==files,"gate identity/digest mismatch")
    require(type(repro) is dict and repro.get("schema")=="szl.reproducibility/v2"
        and repro.get("source_sha")==source and repro.get("build_a")==files and repro.get("build_b")==files,
        "double-build digest mismatch")

def check_runs(runs,source):
    latest={}
    for r in runs:
        if r.get("event")=="push" and r.get("head_branch")=="main" and r.get("head_sha")==source:
            name=r.get("path","").removeprefix(".github/workflows/").removesuffix(".yml")
            if name in WORKFLOWS and r["id"]>latest.get(name,{}).get("id",-1):
                latest[name]=r
    require(set(latest)==WORKFLOWS and all(r.get("conclusion")=="success" and r.get("status")=="completed" for r in latest.values()),"missing/failed main checks")
    return {name:[r["id"],r["run_attempt"]] for name,r in sorted(latest.items())}

def archive(run_id,name,members,source):
    listing=api(f"actions/runs/{run_id}/artifacts")
    items=[a for a in listing["artifacts"] if a.get("name")==name and a.get("expired") is False]
    require(len(items)==1,"missing/ambiguous artifact")
    it=items[0]
    require(it.get("workflow_run",{}).get("head_sha")==source and
        type(it.get("size_in_bytes")) is int and 0<it["size_in_bytes"]<=MAX_ARCHIVE,
        "artifact head/budget mismatch")
    raw=subprocess.check_output(["gh","api",f"repos/{REPO}/actions/artifacts/{it['id']}/zip"],timeout=60)
    require(len(raw)<=MAX_ARCHIVE and it.get("digest")=="sha256:"+sha(raw),"artifact digest mismatch")
    import io
    with ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        require(len(infos)==len(members) and {p.filename for p in infos}==set(members)
            and all(not p.is_dir() and p.file_size<=MAX_ARCHIVE for p in infos)
            and sum(p.file_size for p in infos)<=MAX_ARCHIVE,"artifact member mismatch")
        return {p.filename:z.read(p) for p in infos},it["digest"]

def main_evidence(source,version,files):
    runs=api(f"actions/runs?event=push&branch=main&head_sha={source}&per_page=100")
    checks=check_runs(runs["workflow_runs"],source)
    run_id=checks["publish-pypi"][0]
    g,ga=archive(run_id,"release-gate-receipt",{"release-gate.json"},source)
    r,ra=archive(run_id,"reproducibility-receipt",{"reproducibility.json"},source)
    d,da=archive(run_id,"candidate-distributions",set(files),source)
    validate_receipts(strict(g["release-gate.json"]),strict(r["reproducibility.json"]),source,version,files,"push","branch:main",run_id)
    require({k:sha(v) for k,v in d.items()}==files,"main exact retained bytes mismatch")
    return {"workflows":checks,"archives":{"release-gate-receipt":ga,"reproducibility-receipt":ra,"candidate-distributions":da}}

def check_environment(obj, environment_id):
    require(type(environment_id) is str and environment_id.isdigit() and int(environment_id)>0,"missing pinned pypi environment ID")
    require(obj.get("name")=="pypi" and obj.get("id")==int(environment_id),"native environment identity mismatch")
    reviewers=[r for r in obj.get("protection_rules",[]) if r.get("type")=="required_reviewers"]
    require(len(reviewers)==1 and any(x.get("type")=="User" and x.get("reviewer",{}).get("id")==OWNER_ID and x.get("reviewer",{}).get("login")==OWNER for x in reviewers[0].get("reviewers",[])),"missing native owner reviewer")
    return int(environment_id)

def release_identity(source,tag,stage,release_event=None):
    require(hex_digest(source,40) and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",tag),"invalid source/tag")
    require(api(f"commits/{tag}")["sha"]==source,"tag target mismatch")
    if stage=="draft":
        require(api("commits/main")["sha"]==source,"only current main can stage")
    else:
        r=api(f"releases/tags/{tag}")
        require(type(release_event) is dict and r.get("id")==release_event.get("release",{}).get("id")
            and r.get("tag_name")==tag and r.get("immutable") is True and r.get("draft") is False and r.get("prerelease") is False,
            "not the event's immutable stable release")

def main(stage):
    require(stage in {"draft","verify"},"unknown stage")
    source,tag=os.environ["GITHUB_SHA"],os.environ["GITHUB_REF_NAME"]
    require(os.environ.get("GITHUB_REPOSITORY")==REPO and os.environ.get("GITHUB_RUN_ATTEMPT")=="1","repository/attempt mismatch")
    event=strict(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()) if stage=="verify" else None
    release_identity(source,tag,stage,event)
    eid=os.environ.get("PYPI_ENVIRONMENT_ID","")
    require(eid.isdigit(),"native environment not configured; HOLD")
    environment_id=check_environment(api("environments/pypi"),eid)
    version=tag[1:]
    files=digests(Path("dist"),version)
    validate_receipts(strict(Path("release-gate.json").read_bytes()),strict(Path("reproducibility.json").read_bytes()),
        source,version,files,"release","tag:"+tag,os.environ["GITHUB_RUN_ID"])
    receipt={"schema":"szl.ledger.release-manifest/v1","repository":REPO,"source_sha":source,"tag":tag,
        "package":PROJECT,"version":version,"files":files,"environment_id":environment_id,
        "main":main_evidence(source,version,files)}
    if stage=="draft":
        MANIFEST.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    else:
        raw=(Path("signed")/MANIFEST).read_bytes()
        require(strict(raw)==receipt,"signed manifest differs from candidate")
        with open(os.environ["GITHUB_OUTPUT"],"a") as out:
            print("manifest_sha256="+sha(raw),file=out)

if __name__=="__main__":
    main(sys.argv[1])
