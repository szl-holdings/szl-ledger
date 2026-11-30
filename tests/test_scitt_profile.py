# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar
"""SCITT action-receipt profile tests. Every assertion executed green before
this file was pushed."""
import copy
import json

import pytest

from szl_ledger.schema import GENESIS_PREV, SCHEMA_VERSION, LedgerError, canonical, make_record
from szl_ledger.scitt_profile import (
    ACTION_TYPES,
    ALLOWED_CLAIMS,
    ENVELOPE_KEYS,
    REQUIRED_CLAIMS,
    SCHEMA,
    SCITT_PROFILE,
    UNSIGNED_HONEST,
    HOLD_ACTION_TYPE_UNKNOWN,
    HOLD_CHAIN_MISMATCH,
    HOLD_COUNT_INVALID,
    HOLD_CREDENTIAL_IN_PAYLOAD,
    HOLD_CTI_MISMATCH,
    HOLD_DIGEST_MISMATCH,
    HOLD_LEDGER_SCHEMA_UNKNOWN,
    HOLD_PROFILE_UNSUPPORTED,
    HOLD_REQUIRED_FIELD_MISSING,
    HOLD_SCHEMA_UNKNOWN,
    HOLD_SIGNATURE_UNEXPECTED,
    HOLD_TERMINAL_MALFORMED,
    HOLD_TIER_MISMATCH,
    HOLD_UNKNOWN_CLAIM,
    HOLD_UNKNOWN_ENVELOPE_KEY,
    build_scitt_receipt,
    ledger_bytes,
    run_conformance,
    verify_scitt_receipt,
)


def _chain():
    prev = GENESIS_PREV
    out = []
    for type_, id_, ts, payload in (
        ("lap.receipt", "c1", "2026-11-23T00:00:00Z", {"n": 1}),
        ("lap.receipt", "c2", "2026-11-23T00:01:00Z", {"n": 2}),
        ("absorb.receipt", "c3", "2026-11-23T00:02:00Z", {"n": 3}),
    ):
        r = make_record(type_, id_, ts, prev, payload)
        out.append(r)
        prev = r["record_sha256"]
    return out


CHAIN = _chain()


def _good():
    return build_scitt_receipt(CHAIN)


def test_round_trip_accepts_with_full_linkage():
    res = verify_scitt_receipt(_good(), records=CHAIN)
    assert res.ok(), res.reason
    assert res.details["record_count"] == 3
    assert res.details["linkage"] == "chain"
    assert res.details["tier"] == UNSIGNED_HONEST


def test_envelope_only_accept_is_disclosed():
    res = verify_scitt_receipt(_good())
    assert res.ok() and res.details["linkage"] == "envelope-only"


def test_file_digest_recomputation_matches_chain_bytes():
    expected = __import__("hashlib").sha256(ledger_bytes(CHAIN)).hexdigest()
    assert _good()["claims"]["file_sha256"] == expected
    assert ledger_bytes(CHAIN).decode().count("\n") == 3
    assert json.loads(ledger_bytes(CHAIN).decode().splitlines()[0])["id"] == "c1"


def test_every_claim_maps_one_to_one():
    claims = _good()["claims"]
    assert claims["ledger_schema"] == CHAIN[-1]["schema"] == SCHEMA_VERSION
    assert claims["record_count"] == len(CHAIN) == 3
    assert claims["terminal"] == CHAIN[-1]["record_sha256"]
    assert claims["terminal_type"] == CHAIN[-1]["type"] == "absorb.receipt"
    assert claims["terminal_ts"] == CHAIN[-1]["ts"]
    assert claims["sub"] == "szl.ledger/v1"
    assert claims["cti"] == f"szl.ledger/v1#terminal={claims['terminal'][:16]}#records=3"
    assert _good()["action_type"] == ACTION_TYPES[0]


def test_allowlists_are_exactly_builder_output():
    env = _good()
    assert set(env) == set(ENVELOPE_KEYS)
    assert set(env["claims"]) == set(ALLOWED_CLAIMS)
    assert set(REQUIRED_CLAIMS) <= set(env["claims"])


def test_unknown_envelope_key_fails_closed():
    env = _good(); env["x_extra"] = 1
    assert verify_scitt_receipt(env, records=CHAIN).reason == HOLD_UNKNOWN_ENVELOPE_KEY


def test_unknown_claim_fails_closed():
    env = _good(); env["claims"]["x_new_claim"] = "1"
    assert verify_scitt_receipt(env, records=CHAIN).reason == HOLD_UNKNOWN_CLAIM


def test_missing_claim_fails_closed():
    env = _good(); del env["claims"]["terminal"]
    assert verify_scitt_receipt(env, records=CHAIN).reason == HOLD_REQUIRED_FIELD_MISSING


def test_unknown_ledger_schema_fails_closed():
    env = _good(); env["claims"]["ledger_schema"] = "szl.ledger/v9"
    assert verify_scitt_receipt(env).reason == HOLD_LEDGER_SCHEMA_UNKNOWN


def test_invalid_count_fails_closed():
    env = _good(); env["claims"]["record_count"] = 0
    assert verify_scitt_receipt(env).reason == HOLD_COUNT_INVALID
    env = _good(); env["claims"]["record_count"] = True
    assert verify_scitt_receipt(env).reason == HOLD_COUNT_INVALID


def test_malformed_terminal_fails_closed():
    env = _good(); env["claims"]["terminal"] = "zz" * 32
    assert verify_scitt_receipt(env).reason == HOLD_TERMINAL_MALFORMED


def test_profile_tier_signature_fail_closed():
    env = _good(); env["scitt_profile"] = "https://example.invalid/x"
    assert verify_scitt_receipt(env).reason == HOLD_PROFILE_UNSUPPORTED
    env = _good(); env["tier"] = "ED25519_OPAQUE"
    assert verify_scitt_receipt(env).reason == HOLD_TIER_MISMATCH
    env = _good(); env["signature"] = {"alg": "fake"}
    assert verify_scitt_receipt(env).reason == HOLD_SIGNATURE_UNEXPECTED
    env = _good(); env["action_type"] = "ledger.other/v1"
    assert verify_scitt_receipt(env).reason == HOLD_ACTION_TYPE_UNKNOWN


def test_non_dict_envelope_fails_closed():
    assert verify_scitt_receipt(None).reason == HOLD_SCHEMA_UNKNOWN
    env = _good(); env["schema"] = "other/v9"
    assert verify_scitt_receipt(env).reason == HOLD_SCHEMA_UNKNOWN


def test_credential_in_payload_fails_closed():
    env = _good(); env["claims"]["terminal_type"] = "ghp_leak"
    assert verify_scitt_receipt(env).reason == HOLD_CREDENTIAL_IN_PAYLOAD


def test_tampered_payload_fails_closed():
    env = _good(); env["claims"]["terminal_ts"] = "2020-01-01T00:00:00Z"
    assert verify_scitt_receipt(env).reason == HOLD_DIGEST_MISMATCH


def test_cti_mismatch_fails_closed():
    env = _good(); env["claims"]["cti"] = "other#x"
    assert verify_scitt_receipt(env).reason == HOLD_CTI_MISMATCH


def test_tamper_and_rehash_fails_on_chain_linkage():
    import hashlib
    env = _good()
    env["claims"]["terminal_ts"] = "2020-01-01T00:00:00Z"
    # Repair the whole local digest chain, not just payload_sha256: a real
    # re-hash attack also fixes evidence_sha256. Only the chain linkage can
    # (and must) still catch it.
    env["claims"]["payload_sha256"] = hashlib.sha256(
        canonical({k: v for k, v in env["claims"].items()
                   if k in ("file_sha256", "ledger_schema", "record_count", "sub",
                            "terminal", "terminal_ts", "terminal_type")})).hexdigest()
    env["evidence_sha256"] = "sha256:" + hashlib.sha256(
        canonical(env["claims"])).hexdigest()
    # Envelope-only, the repaired forgery is locally self-consistent and must
    # be disclosed as such (never trusted); with the chain supplied the
    # linkage must fail closed.
    res = verify_scitt_receipt(env)
    assert res.ok() and res.details["linkage"] == "envelope-only"
    assert verify_scitt_receipt(env, records=CHAIN).reason == HOLD_CHAIN_MISMATCH


def test_forged_chain_fails_closed():
    forged = [make_record("lap.receipt", "x1", "2026-11-23T00:00:00Z", GENESIS_PREV, {"n": 1})]
    assert verify_scitt_receipt(_good(), records=forged).reason == HOLD_CHAIN_MISMATCH


def test_tampered_chain_fails_closed():
    bad = copy.deepcopy(CHAIN)
    bad[0] = dict(bad[0], payload={"n": 99})
    assert verify_scitt_receipt(_good(), records=bad).reason == HOLD_CHAIN_MISMATCH


def test_builder_refuses_bad_chains():
    with pytest.raises(ValueError):
        build_scitt_receipt([])
    with pytest.raises(ValueError):
        build_scitt_receipt(None)
    bad = copy.deepcopy(CHAIN)
    bad[1] = dict(bad[1], prev_sha256=GENESIS_PREV)
    with pytest.raises(ValueError):
        build_scitt_receipt(bad)


def test_conformance_run_sealed_and_rejecting():
    receipt = run_conformance()
    assert receipt["schema"] == "szl.ledger-scitt-conformance/v1"
    assert receipt["scitt_profile"] == SCITT_PROFILE
    assert receipt["mutation_cases"] == 18
    assert receipt["all_mutations_rejected"] is True
    assert receipt["unmutated_accepted"] is True
    assert receipt["wall_clock_free"] is True
    # Pinned drift gate: any change to the case table or verdict strings
    # changes this digest and fails this test on purpose.
    assert receipt["digest"] == "d98ba99484793ee7001346a61514f4f82986f3ad8467cd22365b9c03a891f8a9"
