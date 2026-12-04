# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar
"""Adversarial test suite for the szl-ledger portability chain (FA4/TK lane).

Every vector is deterministic and offline. The suite asserts:
- records embed kernel-computed SCITT verdicts (never a verdict parameter)
- parity is recomputed on every replay; honest SCITT_HOLD_* verdicts and the
  envelope-only ACCEPT limit are valid evidence, recorded verbatim, never
  coerced or upgraded
- the chain is fail-closed: tamper, forge, orphan, or go nonfinite and it rejects
- probes measure the kernel's own controls honestly
- no receipt authorizes trust: production_admission stays NOT_EVALUATED and
  Λ stays Conjecture 1 — untouched
"""

import copy
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest  # noqa: E402

from szl_ledger import portability as sp  # noqa: E402
from szl_ledger.scitt_profile import (  # noqa: E402
    HOLD_CHAIN_MISMATCH,
    HOLD_DIGEST_MISMATCH,
    VER_ACCEPT,
    build_scitt_receipt,
)
from szl_ledger.schema import (  # noqa: E402
    GENESIS_PREV,
    LedgerError,
    canonical,
    make_record,
)

SPEC_ALL = {
    "clean_chain": True,
    "tamper_envelope": True,
    "forged_chain": True,
    "rehash_forgery": True,
    "envelope_only": True,
    "multi_run": True,
}

SPEC_MIN = {
    "clean_chain": True,
    "tamper_envelope": False,
    "forged_chain": False,
    "rehash_forgery": False,
    "envelope_only": False,
    "multi_run": False,
}


def _chain():
    return sp._synth_chain()


def _clean_record(relpath="runs/clean/receipt.json"):
    chain = _chain()
    return sp.make_record(relpath, build_scitt_receipt(chain), records=chain)


def _chain_with_clean_record():
    record = _clean_record()
    chain = sp.build_chain([record], SPEC_MIN)
    return chain, record


# --- strict_load -----------------------------------------------------------


def test_strict_load_accepts_plain_object():
    obj = sp.strict_load('{"a": 1, "b": [true, null, "x"]}')
    assert obj == {"a": 1, "b": [True, None, "x"]}


def test_strict_load_refuses_duplicate_keys():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": 1, "a": 2}')
    assert "STRICT_LOAD_DUPLICATE_KEY" in str(caught.value)


def test_strict_load_refuses_nan():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": NaN}')
    assert "STRICT_LOAD_NONFINITE" in str(caught.value)


def test_strict_load_refuses_infinity():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": Infinity}')
    assert "STRICT_LOAD_NONFINITE" in str(caught.value)


def test_strict_load_refuses_neg_infinity():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": -Infinity}')
    assert "STRICT_LOAD_NONFINITE" in str(caught.value)


def test_strict_load_refuses_malformed_text():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load('{"a": 1,,}')
    assert "STRICT_LOAD_MALFORMED" in str(caught.value)


def test_strict_load_refuses_non_string():
    with pytest.raises(sp.ChainError) as caught:
        sp.strict_load({"a": 1})
    assert "STRICT_LOAD_MALFORMED" in str(caught.value)


# --- normalize_relpath ------------------------------------------------------


def test_normalize_backslash_to_posix():
    assert sp.normalize_relpath("runs\\clean\\receipt.json") == "runs/clean/receipt.json"


def test_normalize_refuses_drive_prefix():
    with pytest.raises(sp.ChainError) as caught:
        sp.normalize_relpath("C:/runs/receipt.json")
    assert "RELPATH_DRIVE_PREFIX_REFUSED" in str(caught.value)


def test_normalize_refuses_absolute():
    with pytest.raises(sp.ChainError) as caught:
        sp.normalize_relpath("/runs/receipt.json")
    assert "RELPATH_ABSOLUTE_REFUSED" in str(caught.value)
    with pytest.raises(sp.ChainError):
        sp.normalize_relpath("\\runs\\receipt.json")


def test_normalize_refuses_traversal():
    with pytest.raises(sp.ChainError) as caught:
        sp.normalize_relpath("runs/../receipt.json")
    assert "RELPATH_TRAVERSAL_REFUSED" in str(caught.value)


def test_normalize_refuses_empty_and_non_string():
    with pytest.raises(sp.ChainError):
        sp.normalize_relpath("")
    with pytest.raises(sp.ChainError):
        sp.normalize_relpath(None)


def test_normalize_refuses_empty_component():
    with pytest.raises(sp.ChainError) as caught:
        sp.normalize_relpath("runs//receipt.json")
    assert "RELPATH_MALFORMED" in str(caught.value)


# --- make_record -----------------------------------------------------------


def test_make_record_runs_kernel_and_embeds_verdict():
    record = _clean_record()
    verdict = record["recorded_verdict"]
    assert record["relpath"] == "runs/clean/receipt.json"
    assert verdict["verdict"] == VER_ACCEPT
    assert verdict["details"]["linkage"] == "chain"
    assert verdict["details"]["record_count"] == 3
    assert verdict["details"]["tier"] == "UNSIGNED_HONEST"


def test_make_record_reject_path_is_valid_evidence():
    chain = _chain()
    envelope = build_scitt_receipt(chain)
    envelope["claims"]["terminal_ts"] = "2020-01-01T00:00:00Z"
    record = sp.make_record("runs/tampered/receipt.json", envelope, records=chain)
    assert record["recorded_verdict"]["reason"] == HOLD_DIGEST_MISMATCH  # honest, never coerced


def test_make_record_envelope_only_limit_recorded_verbatim():
    chain = _chain()
    record = sp.make_record(
        "runs/envonly/receipt.json", build_scitt_receipt(chain), records=None
    )
    verdict = record["recorded_verdict"]
    assert verdict["verdict"] == VER_ACCEPT
    assert verdict["details"]["linkage"] == "envelope-only"  # disclosed limit, never upgraded


def test_make_record_refuses_non_dict_envelope():
    with pytest.raises(sp.ChainError) as caught:
        sp.make_record("runs/x/receipt.json", "not-an-envelope")
    assert "RECORD_ENVELOPE_MALFORMED" in str(caught.value)


def test_make_record_refuses_non_list_records():
    with pytest.raises(sp.ChainError) as caught:
        sp.make_record("runs/x/receipt.json", build_scitt_receipt(_chain()), records="not-a-list")
    assert "RECORDS_MALFORMED" in str(caught.value)


def test_make_record_refuses_non_dict_records_entry():
    chain = _chain()
    with pytest.raises(sp.ChainError) as caught:
        sp.make_record("runs/x/receipt.json", build_scitt_receipt(chain), records=chain + ["nope"])
    assert "RECORDS_ENTRY_MALFORMED" in str(caught.value)


def test_make_record_normalizes_relpath():
    record = sp.make_record("runs\\clean\\receipt.json", build_scitt_receipt(_chain()), records=_chain())
    assert record["relpath"] == "runs/clean/receipt.json"


def test_make_record_deterministic():
    one = _clean_record()
    two = _clean_record()
    assert canonical(one) == canonical(two)


# --- replay / record_id ----------------------------------------------------


def test_replay_parity_pass_on_honest_record():
    assert sp.replay_record(_clean_record())["parity"] is True


def test_replay_parity_fail_on_tampered_verdict():
    record = _clean_record()
    record["recorded_verdict"]["reason"] = "SCITT_HOLD_FABRICATED"
    assert sp.replay_record(record)["parity"] is False


def test_replay_parity_fail_on_tampered_envelope():
    record = _clean_record()
    record["envelope"]["claims"]["terminal_ts"] = "2020-01-01T00:00:00Z"
    assert sp.replay_record(record)["parity"] is False


def test_replay_parity_fail_on_swapped_chain():
    record = _clean_record()
    forged = [make_record("lap.receipt", "x1", "2026-11-23T00:00:00Z", GENESIS_PREV, {"n": 1})]
    record["records"] = forged
    assert sp.replay_record(record)["parity"] is False


def test_replay_rejects_missing_fields():
    record = _clean_record()
    del record["recorded_verdict"]
    with pytest.raises(sp.ChainError) as caught:
        sp.replay_record(record)
    assert "RECORD_MISSING_FIELD" in str(caught.value)


def test_record_id_changes_on_tamper():
    record = _clean_record()
    before = sp.record_id(record)
    record["envelope"]["claims"]["terminal_ts"] = "2020-01-01T00:00:00Z"
    assert sp.record_id(record) != before


# --- build_chain -----------------------------------------------------------


def test_build_chain_basic_fields():
    chain, _ = _chain_with_clean_record()
    assert chain["kind"] == sp.CHAIN_KIND
    assert chain["spec"] == SPEC_MIN
    assert chain["prev"] == sp.GENESIS
    assert chain["signature"] == "UNSIGNED_HONEST"
    assert chain["production_admission"] == "NOT_EVALUATED"
    assert chain["lambda_status"] == sp.LAMBDA_STATUS
    assert chain["labels"] == sp.LABELS_HONESTY["labels"]
    assert len(chain["records"]) == 1


def test_build_chain_inputs_are_record_hashes():
    chain, record = _chain_with_clean_record()
    assert chain["inputs"]["runs/clean/receipt.json"] == sp.record_id(record)


def test_build_chain_refuses_empty_records():
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([], SPEC_MIN)
    assert "BUILD:NO_RECORDS" in str(caught.value)


def test_build_chain_refuses_non_bool_spec():
    spec = dict(SPEC_MIN)
    spec["clean_chain"] = 1
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record()], spec)
    assert "SPEC_FLAG_NOT_BOOL" in str(caught.value)


def test_build_chain_refuses_unknown_spec_flag():
    spec = dict(SPEC_MIN)
    spec["extra_flag"] = True
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record()], spec)
    assert "SPEC_UNKNOWN_FLAG" in str(caught.value)


def test_build_chain_refuses_missing_spec_flag():
    spec = dict(SPEC_MIN)
    del spec["clean_chain"]
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record()], spec)
    assert "SPEC_MISSING_FLAG" in str(caught.value)


def test_build_chain_refuses_duplicate_relpath():
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([_clean_record(), _clean_record()], SPEC_MIN)
    assert "BUILD:DUPLICATE_RELPATH" in str(caught.value)


def test_build_chain_prev_linking():
    chain1, _ = _chain_with_clean_record()
    record2 = sp.make_record(
        "runs/second/receipt.json", build_scitt_receipt(_chain()), records=_chain()
    )
    chain2 = sp.build_chain([record2], SPEC_MIN, prev=chain1["self_hash"])
    assert chain2["prev"] == chain1["self_hash"]


def test_build_chain_self_hash_blank_idiom():
    chain, _ = _chain_with_clean_record()
    recomputed = copy.deepcopy(chain)
    recomputed["self_hash"] = ""
    expected = sp._sha256_hex(sp._strict_canon(recomputed))
    assert chain["self_hash"] == expected


def test_build_chain_refuses_nonfinite_record():
    # the strict seal refuses what json.dumps would happily emit as NaN;
    # the honest verdict below is whatever the kernel computed — the refusal
    # happens at seal time, never by mutating the recorded verdict
    record = _clean_record()
    record["records"][0]["payload"]["x"] = float("nan")
    with pytest.raises(sp.ChainError) as caught:
        sp.build_chain([record], SPEC_MIN)
    assert "NONFINITE_REFUSED" in str(caught.value)


# --- verify_receipts -------------------------------------------------------


def test_verify_honest_chain_verified():
    chain, _ = _chain_with_clean_record()
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "VERIFIED"
    assert verdict["fail_reasons"] == []
    assert verdict["n_audited"] == 1
    assert verdict["parity_pass"] == 1
    assert verdict["production_admission"] == "NOT_EVALUATED"
    assert verdict["lambda_status"] == sp.LAMBDA_STATUS


def test_verify_tampered_record_rejects():
    chain, _ = _chain_with_clean_record()
    chain["records"][0]["recorded_verdict"]["reason"] = "SCITT_HOLD_FABRICATED"
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    # tampering a sealed record breaks the input hash before parity is reached
    assert any("INPUT_HASH_MISMATCH" in r for r in verdict["fail_reasons"])
    assert any("SELF_HASH_MISMATCH" in r for r in verdict["fail_reasons"])


def test_verify_parity_fail_with_consistent_hash():
    # parity-fail path: verdict tampered but the input hash re-rendered to
    # match, so verification reaches the replay and computes parity False
    chain, _ = _chain_with_clean_record()
    record = chain["records"][0]
    record["recorded_verdict"]["reason"] = "SCITT_HOLD_FABRICATED"
    chain["inputs"][record["relpath"]] = sp.record_id(record)
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("PARITY_FAIL" in r for r in verdict["fail_reasons"])
    assert verdict["parity_pass"] == 0


def test_verify_tampered_inputs_rejects():
    chain, _ = _chain_with_clean_record()
    chain["records"][0]["envelope"]["claims"]["terminal_ts"] = "2020-01-01T00:00:00Z"
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("INPUT_HASH_MISMATCH" in r for r in verdict["fail_reasons"])


def test_verify_orphan_input_rejects():
    chain, _ = _chain_with_clean_record()
    chain["inputs"]["runs/ghost/receipt.json"] = "0" * 64
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("INPUT_ORPHAN" in r for r in verdict["fail_reasons"])


def test_verify_missing_record_input_rejects():
    chain, _ = _chain_with_clean_record()
    del chain["inputs"]["runs/clean/receipt.json"]
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("INPUT_HASH_MISMATCH" in r for r in verdict["fail_reasons"])


def test_verify_wrong_kind_raises():
    chain, _ = _chain_with_clean_record()
    chain["kind"] = "other/v9"
    with pytest.raises(sp.ChainError) as caught:
        sp.verify_receipts(chain)
    assert "KIND_MISMATCH" in str(caught.value)


def test_verify_forged_signature_rejects():
    chain, _ = _chain_with_clean_record()
    chain["signature"] = "MERKLE_SIGNED_BY_SOMEONE"
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("SIGNATURE_NOT_UNSIGNED_HONEST" in r for r in verdict["fail_reasons"])


def test_verify_self_hash_mismatch_rejects():
    chain, _ = _chain_with_clean_record()
    chain["self_hash"] = "f" * 64
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("SELF_HASH_MISMATCH" in r for r in verdict["fail_reasons"])


def test_verify_lambda_status_tamper_rejects():
    chain, _ = _chain_with_clean_record()
    chain["lambda_status"] = "Conjecture 2 (upgraded by this chain)"
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("SELF_HASH_MISMATCH" in r for r in verdict["fail_reasons"])


def test_verify_bad_prev_rejects():
    chain, _ = _chain_with_clean_record()
    chain["prev"] = "xyz"
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("PREV_MALFORMED" in r for r in verdict["fail_reasons"])


def test_verify_non_dict_raises():
    with pytest.raises(sp.ChainError) as caught:
        sp.verify_receipts(["not", "a", "chain"])
    assert "VERIFY:CHAIN_MALFORMED" in str(caught.value)


def test_verify_production_admission_stays_not_evaluated():
    chain, _ = _chain_with_clean_record()
    chain["production_admission"] = "ADMIT"
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    # the honest verdict itself never carries admission
    assert verdict["production_admission"] == "NOT_EVALUATED"


def test_verify_wall_ms_reported_never_gates():
    chain, _ = _chain_with_clean_record()
    verdict = sp.verify_receipts(chain)
    assert verdict["wall_ms"] is None or isinstance(verdict["wall_ms"], (int, float))
    assert verdict["decision"] == "VERIFIED"  # timing never influenced it


def test_verify_rejects_records_without_list():
    chain, _ = _chain_with_clean_record()
    chain["records"] = {"relpath": "runs/clean/receipt.json"}
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("RECORDS_MALFORMED" in r for r in verdict["fail_reasons"])


def test_verify_shape_error_recorded_and_not_audited():
    # a structurally broken record is recorded as a fail reason and never
    # counted as audited; the input hash is re-rendered to match so the
    # verdict comes from the record-shape refusal itself
    chain, _ = _chain_with_clean_record()
    record = chain["records"][0]
    record["envelope"] = "not-a-dict"
    chain["inputs"][record["relpath"]] = sp._sha256_hex(sp._strict_canon(record))
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "REJECTED"
    assert any("RECORD_ENVELOPE_MALFORMED" in r for r in verdict["fail_reasons"])
    assert verdict["n_audited"] == 0


# --- synth fixtures --------------------------------------------------------


def test_synth_fixture_set_deterministic():
    one = sp.synth_fixture_set(SPEC_ALL)
    two = sp.synth_fixture_set(SPEC_ALL)
    assert canonical(one) == canonical(two)


def test_synth_all_flags_fixture_names():
    names = [name for name, _, _ in sp.synth_fixture_set(SPEC_ALL)]
    assert names == ["clean", "tampered", "forged", "rehash", "envonly", "clean-run2"]


def test_synth_no_fixtures_selected_raises():
    spec = {flag: False for flag in sp.SYNTH_SPEC_FLAGS}
    with pytest.raises(sp.ChainError) as caught:
        sp.synth_fixture_set(spec)
    assert "SYNTH:NO_FIXTURES_SELECTED" in str(caught.value)


def test_synth_fixture_verdicts_measured():
    for name, envelope, chain in sp.synth_fixture_set(SPEC_ALL):
        record = sp.make_record("runs/%s/receipt.json" % name, envelope, records=chain)
        verdict = record["recorded_verdict"]
        if name == "clean":
            assert verdict["verdict"] == VER_ACCEPT
            assert verdict["details"]["linkage"] == "chain"
        elif name == "tampered":
            assert verdict["reason"] == HOLD_DIGEST_MISMATCH
        elif name == "forged":
            assert verdict["reason"] == HOLD_CHAIN_MISMATCH
        elif name == "rehash":
            # repaired local digests must still fail on chain linkage
            assert verdict["reason"] == HOLD_CHAIN_MISMATCH
        elif name == "envonly":
            assert verdict["verdict"] == VER_ACCEPT
            assert verdict["details"]["linkage"] == "envelope-only"


def test_build_synth_rundir_writes_canonical_files(tmp_path):
    records, relpaths = sp.build_synth_rundir(str(tmp_path), SPEC_ALL)
    assert len(records) == 6
    assert "runs/clean/envelope.json" in relpaths
    assert "runs/clean/ledger.jsonl" in relpaths
    assert "runs/envonly/envelope.json" in relpaths
    assert "runs/envonly/ledger.jsonl" not in relpaths  # records=None renders no ledger
    env_path = os.path.join(str(tmp_path), "runs", "clean", "envelope.json")
    with open(env_path, "rb") as fh:
        assert fh.read() == sp._strict_canon(records[0]["envelope"])
    ledger_path = os.path.join(str(tmp_path), "runs", "clean", "ledger.jsonl")
    with open(ledger_path, "rb") as fh:
        from szl_ledger.scitt_profile import ledger_bytes

        assert fh.read() == ledger_bytes(records[0]["records"])


def test_synth_rundir_records_replay_parity(tmp_path):
    records, _ = sp.build_synth_rundir(str(tmp_path), SPEC_ALL)
    for record in records:
        assert sp.replay_record(record)["parity"] is True


def test_synth_chain_round_trip_verified(tmp_path):
    records, _ = sp.build_synth_rundir(str(tmp_path), SPEC_ALL)
    chain = sp.build_chain(records, SPEC_ALL)
    verdict = sp.verify_receipts(chain)
    assert verdict["decision"] == "VERIFIED"
    assert verdict["n_audited"] == 6
    assert verdict["parity_pass"] == 6


# --- probes ----------------------------------------------------------------


def test_probe_engines_measures_ten_controls():
    result = sp.probe_engines()
    assert result["n_total"] == 10
    assert [p["probe"] for p in result["probes"]][0] == "c1_canon_determinism"
    assert [p["probe"] for p in result["probes"]][-1] == "c10_registry_complete"


def test_probe_engines_all_ok():
    result = sp.probe_engines()
    assert result["all_ok"] is True
    assert result["n_ok"] == 10


def test_probe_engines_deterministic():
    one = sp.probe_engines()
    two = sp.probe_engines()
    assert canonical(one) == canonical(two)


def test_probe_machine_cpu_number_or_unavailable():
    machine = sp.probe_machine()
    assert isinstance(machine["cpu"], int) or machine["cpu"] == "UNAVAILABLE"


def test_probe_machine_ram_number_or_unavailable():
    machine = sp.probe_machine()
    assert isinstance(machine["ram"], int) or machine["ram"] == "UNAVAILABLE"


def test_labels_honesty_map():
    labels = sp.LABELS_HONESTY["labels"]
    for key in (
        "recorded_verdict",
        "parity",
        "inputs",
        "self_hash",
        "signature",
        "wall_ms",
        "production_admission",
        "lambda_status",
    ):
        assert key in labels
    assert "NOT_EVALUATED" in labels["production_admission"]
    assert "Conjecture 1" in labels["lambda_status"]


# --- kernel boundary (engine honesty, measured not asserted) ----------------


def test_kernel_genesis_prev_is_64_zeros():
    assert GENESIS_PREV == "0" * 64


def test_kernel_tampered_chain_record_fails_closed():
    chain = _chain()
    bad = dict(chain[1], payload={"n": 99})
    with pytest.raises(LedgerError):
        from szl_ledger.scitt_profile import replay_chain

        replay_chain([chain[0], bad, chain[2]])
