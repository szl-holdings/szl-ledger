"""Synthetic release-identity/admission fixtures; no provider or network."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile
import szl_release_policy as p
import szl_owner_review as owner
from szl_reproducibility_gate import digests

SOURCE="a"*40
VERSION="0.1.2"
TAG="v"+VERSION
EID=123456
RUN="99"

class ReleaseControls(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory=Path(self.tmp.name)
        for name in p.expected_names(VERSION):
            (self.directory/name).write_bytes(("synthetic-"+name).encode())
        self.files=digests(self.directory,VERSION)
        self.gate=[{"package":p.PROJECT,"repository":p.REPO,"source_sha":SOURCE,"version":VERSION,
          "environment":"pypi","event":"push","ref":"branch:main","run_id":RUN,
          "top_level":["szl_ledger"],"files":self.files}]
        self.repro={"schema":"szl.reproducibility/v2","source_sha":SOURCE,"build_a":self.files,"build_b":self.files}
        self.manifest={"repository":p.REPO,"source_sha":SOURCE,"tag":TAG,"package":p.PROJECT,
                       "version":VERSION,"environment_id":EID,"files":self.files}
        self.digest=p.sha(json.dumps(self.manifest).encode())
        self.approvals=[{"state":"approved","comment":f"approve szl-ledger {VERSION} manifest-sha256 {self.digest}",
            "environments":[{"id":EID,"name":"pypi"}],"user":{"id":p.OWNER_ID,"login":p.OWNER}}]

    def test_valid_receipts_and_each_binding(self):
        p.validate_receipts(self.gate,self.repro,SOURCE,VERSION,self.files,"push","branch:main",RUN)
        for field,value in (("source_sha","b"*40),("version","0.1.1"),("run_id","100"),
                            ("event","release"),("ref","tag:v0.1.2"),("repository","other/test")):
            with self.subTest(field=field):
                bad=[dict(self.gate[0],**{field:value})]
                with self.assertRaises(ValueError):p.validate_receipts(bad,self.repro,SOURCE,VERSION,self.files,"push","branch:main",RUN)
        with self.assertRaises(ValueError):p.validate_receipts(self.gate,dict(self.repro,build_b={}),SOURCE,VERSION,self.files,"push","branch:main",RUN)

    def test_gate_owner_and_hash_tamper(self):
        def check(approval=self.approvals,manifest=self.manifest,attempt="1",tag=TAG,eid=EID):
            return owner.check(approval,manifest,self.digest,SOURCE,tag,RUN,attempt,eid,self.directory)
        self.assertEqual(check()["decision"],"approved")
        for record in [[],self.approvals*2,[dict(self.approvals[0],state="rejected")],
                       [dict(self.approvals[0],comment="approve")],
                       [dict(self.approvals[0],user={"id":2,"login":p.OWNER})]]:
            with self.assertRaises(ValueError):check(approval=record)
        for params in ({"attempt":"2"},{"tag":"v0.1.1"},{"eid":1},
                       {"manifest":dict(self.manifest,source_sha="b"*40)}):
            with self.assertRaises(ValueError):check(**params)
        next(self.directory.iterdir()).write_text("replacement")
        with self.assertRaises(ValueError):check()

    def test_native_environment_fail_closed(self):
        valid={"id":EID,"name":"pypi","protection_rules":[{"type":"required_reviewers",
                      "reviewers":[{"type":"User","reviewer":{"login":p.OWNER,"id":p.OWNER_ID}}]}]}
        self.assertEqual(p.check_environment(valid,str(EID)),EID)
        for obj,eid in ((valid,""),(valid,"999"),({"id":EID,"name":"pypi","protection_rules":[]},str(EID)),
                        (dict(valid,name="other"),str(EID))):
            with self.assertRaises(ValueError):p.check_environment(obj,eid)

    def test_required_exact_main_checks(self):
        runs=[{"event":"push","head_branch":"main","head_sha":SOURCE,"id":i+1,"run_attempt":1,
               "path":f".github/workflows/{n}.yml","status":"completed","conclusion":"success"}
              for i,n in enumerate(sorted(p.WORKFLOWS))]
        self.assertEqual(set(p.check_runs(runs,SOURCE)),p.WORKFLOWS)
        for bad in (runs[:-1],runs+[dict(runs[0],id=999,conclusion="failure")]):
            with self.assertRaises(ValueError):p.check_runs(bad,SOURCE)

    def test_exact_archive_and_bounds(self):
        buf=io.BytesIO()
        with ZipFile(buf,"w") as z:z.writestr("release-gate.json",b"{}")
        raw=buf.getvalue()
        item={"id":17,"name":"release-gate-receipt","expired":False,"size_in_bytes":len(raw),
              "digest":"sha256:"+hashlib.sha256(raw).hexdigest(),"workflow_run":{"head_sha":SOURCE}}
        with patch.object(p,"api",return_value={"artifacts":[item]}),patch.object(p.subprocess,"check_output",return_value=raw):
            self.assertEqual(p.archive(99,"release-gate-receipt",{"release-gate.json"},SOURCE)[0],{"release-gate.json":b"{}"})
            with self.assertRaises(ValueError):p.archive(99,"release-gate-receipt",{"other"},SOURCE)
        with patch.object(p,"api",return_value={"artifacts":[dict(item,digest="sha256:"+"b"*64)]}),patch.object(p.subprocess,"check_output",return_value=raw):
            with self.assertRaises(ValueError):p.archive(99,"release-gate-receipt",{"release-gate.json"},SOURCE)

    def test_tag_source_and_immutable_release(self):
        release={"id":3,"tag_name":TAG,"immutable":True,"draft":False,"prerelease":False}
        with patch.object(p,"api",side_effect=[{"sha":SOURCE},{"sha":SOURCE}]):p.release_identity(SOURCE,TAG,"draft")
        with patch.object(p,"api",side_effect=[{"sha":SOURCE},release]):p.release_identity(SOURCE,TAG,"verify",{"release":{"id":3}})
        for r in (dict(release,draft=True),dict(release,immutable=False),dict(release,id=4)):
            with patch.object(p,"api",side_effect=[{"sha":SOURCE},r]),self.assertRaises(ValueError):
                p.release_identity(SOURCE,TAG,"verify",{"release":{"id":3}})
        with patch.object(p,"api",return_value={"sha":"b"*40}),self.assertRaises(ValueError):
            p.release_identity(SOURCE,TAG,"draft")

    def test_main_evidence_retained_bytes(self):
        runs=[{"event":"push","head_branch":"main","head_sha":SOURCE,"id":i+1,"run_attempt":1,
               "path":f".github/workflows/{n}.yml","status":"completed","conclusion":"success"}
              for i,n in enumerate(sorted(p.WORKFLOWS))]
        run_id=next(x["id"] for x in runs if x["path"].endswith("publish-pypi.yml"))
        gate=[dict(self.gate[0],run_id=str(run_id))]
        payload={n:(self.directory/n).read_bytes() for n in self.files}
        def archive(_id,name,_members,_sha):
            return ({"release-gate-receipt":{"release-gate.json":json.dumps(gate).encode()},
                     "reproducibility-receipt":{"reproducibility.json":json.dumps(self.repro).encode()},
                     "candidate-distributions":payload}[name],"sha256:"+"c"*64)
        with patch.object(p,"api",return_value={"workflow_runs":runs}),patch.object(p,"archive",side_effect=archive):
            self.assertEqual(set(p.main_evidence(SOURCE,VERSION,self.files)["workflows"]),p.WORKFLOWS)
            payload[next(iter(payload))]=b"tampered"
            with self.assertRaises(ValueError):p.main_evidence(SOURCE,VERSION,self.files)

    def test_workflow_publish_only_and_draft_only(self):
        root=Path(__file__).resolve().parents[1]/"workflows"
        sign=(root/"release-sign.yml").read_text()
        publish=(root/"publish-pypi.yml").read_text()
        self.assertIn("--draft --target",sign)
        self.assertNotIn("workflow_dispatch:",sign)
        self.assertNotIn("gh release edit",sign)
        self.assertIn("if: github.event_name == 'release'",publish.split("  publish:",1)[1])
        self.assertIn("if: github.event_name == 'push' && github.ref == 'refs/heads/main'",publish)
        self.assertIn("cosign verify-blob",publish)
        self.assertIn("szl_owner_review.py",publish)

    def test_strict_duplicate_and_extra_files(self):
        with self.assertRaises(ValueError):p.strict(b'{"a":1,"a":2}')
        (self.directory/"extra").touch()
        with self.assertRaises(ValueError):digests(self.directory,VERSION)

if __name__=="__main__":unittest.main()
