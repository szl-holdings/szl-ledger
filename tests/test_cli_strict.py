"""Generic synthetic local CLI only; no network, credentials or real evidence."""
import pathlib
import tempfile
import unittest
from szl_ledger.cli import main
from szl_ledger.jsonl import append_event, verify_chain
from szl_ledger.schema import LedgerError


class StrictCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = pathlib.Path(self.temp.name)/"synthetic.jsonl"

    def append(self, payload, event_id="a"):
        return main(["append", str(self.path), "--type","synthetic","--id",event_id,
                     "--ts","2000-01-01T00:00:00Z","--payload",payload])

    def test_missing_empty_and_malformed_payload_fail_before_write(self):
        self.assertEqual(main(["validate",str(self.path)]),1)
        for payload in ('{"a":1,"a":2}','{"x":{"a":1,"a":1}}','{"x":NaN}','{"x":Infinity}',
                        '{"x":1e999}','[]','{"x":"\\ud800"}'):
            with self.subTest(payload=payload):
                self.assertEqual(self.append(payload),1)
                self.assertFalse(self.path.exists())
        self.path.write_bytes(b"")
        self.assertFalse(verify_chain(self.path)[0])

    def test_invalid_direct_record_does_not_create_file(self):
        for args in (("", "id", "ts", {}), ("type", "", "ts", {}), ("type","id","ts",{"n":float("nan")})):
            with self.assertRaises(LedgerError):
                append_event(self.path,*args)
            self.assertFalse(self.path.exists())

    def test_tamper_and_malformed_wire_block_append(self):
        self.assertEqual(self.append('{"x":1}'),0)
        self.assertEqual(self.append('{"x":2}','b'),0)
        self.assertEqual(main(["validate",str(self.path)]),0)
        raw=self.path.read_bytes()
        bad=(raw.replace(b'"x":1',b'"x":9',1), raw[:-1], raw+b"\n",
             raw.replace(b'"x":1',b'"x":1,"x":1',1),b"\xff\n")
        for data in bad:
            self.path.write_bytes(data)
            self.assertEqual(main(["validate",str(self.path)]),1)
            self.assertEqual(self.append("{}", "c"),1)
            self.assertEqual(self.path.read_bytes(),data)
