"""Ledger protected owner review, adapting SZL Frontier@d6ea4841 (not its env ID)."""
import json
import os
from pathlib import Path
import sys
from szl_release_policy import OWNER,OWNER_ID,validate_files,require,hex_digest,strict,sha,release_identity,check_environment,api
from szl_reproducibility_gate import PROJECT,REPO,digests

def check(approvals, manifest, manifest_digest, source, tag, run, attempt, eid, directory):
    require(attempt=="1" and source==manifest.get("source_sha") and tag==manifest.get("tag")
        and manifest.get("repository")==REPO and manifest.get("package")==PROJECT and tag=="v"+manifest.get("version","")
        and type(eid) is int and eid>0 and manifest.get("environment_id")==eid and hex_digest(manifest_digest),
        "release identity or attempt mismatch")
    files=validate_files(manifest.get("files"),manifest["version"])
    require(digests(directory,manifest["version"])==files,"downloaded bytes mismatch")
    relevant=[r for r in approvals if any(e.get("id")==eid and e.get("name")=="pypi" for e in r.get("environments",[]))]
    phrase=f"approve {PROJECT} {manifest['version']} manifest-sha256 {manifest_digest}"
    require(len(relevant)==1 and relevant[0].get("state")=="approved" and
        relevant[0].get("user",{}).get("id")==OWNER_ID and relevant[0].get("user",{}).get("login")==OWNER
        and relevant[0].get("comment")==phrase,"missing exact native owner approval")
    return {"schema":"szl.ledger.owner-review/v1","repository":REPO,"source_sha":source,"tag":tag,
            "run":run,"attempt":attempt,"environment_id":eid,"manifest_sha256":manifest_digest,
            "files":files,"reviewer":OWNER,"reviewer_id":OWNER_ID,"decision":"approved"}

if __name__=="__main__":
    raw=Path("signed/release-manifest.json").read_bytes()
    digest=sha(raw)
    require(digest==os.environ["MANIFEST_SHA256"],"signed manifest handoff mismatch")
    manifest=strict(raw)
    source,tag=os.environ["GITHUB_SHA"],os.environ["GITHUB_REF_NAME"]
    release_identity(source,tag,"verify",strict(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()))
    check_environment(api("environments/pypi"),os.environ["PYPI_ENVIRONMENT_ID"])
    rec=check(strict(sys.stdin.buffer.read()),manifest,digest,os.environ["GITHUB_SHA"],os.environ["GITHUB_REF_NAME"],
        os.environ["GITHUB_RUN_ID"],os.environ["GITHUB_RUN_ATTEMPT"],int(os.environ["PYPI_ENVIRONMENT_ID"]),Path("dist"))
    Path("deployment-review.json").write_text(json.dumps(rec,sort_keys=True,indent=2)+"\n")
