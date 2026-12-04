# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar
"""Portability chain over recorded SCITT receipt verdicts (FA4/TK lane).

Doctrine (inherits the kernel's deny-first honesty boundary):
- FAIL-CLOSED. Every structural doubt is a typed ChainError with a stable
  code, or an honest rejected verification verdict; nothing is waived.
- PARITY IS COMPUTED, NEVER ASSERTED. A record carries no verdict parameter:
  the recorded verdict is produced by RUNNING the kernel
  (verify_scitt_receipt) itself, and every verification re-runs the kernel
  and compares canonical bytes. Every verdict the kernel honestly emits is
  valid recorded evidence: SCITT_ACCEPT_DETAILS_ONLY (envelope-only or with
  chain linkage, disclosed in details.linkage) and every SCITT_HOLD_* reason
  are all first-class; reproducing the same verdict is a parity PASS. No
  manufactured green — an ACCEPT with linkage "envelope-only" is recorded as
  exactly that honest limit, never upgraded.
- PROBE-FREE VERIFICATION. verify_receipts re-renders the bundle and
  re-runs the kernel in-package. No network, no clock, no environment probes
  gate the verdict. The chain is sealed with an honest UNSIGNED_HONEST
  signature (the kernel's own tier idiom): this module never signs
  anything, and signature material other than UNSIGNED_HONEST fails closed.
- RUN-RELATIVE PATHS. Artifact paths are run-relative POSIX paths. Windows
  backslashes are normalized to "/", drive prefixes and absolute paths are
  refused, traversal components are refused. No Windows path ever enters
  canonical bytes.
- HONESTY BOUNDARY (inherited from the kernel): a parity-PASS receipt is NOT
  proof that the envelope seals a ledger file on disk that is trusted,
  unmodified, or authoritative, and NO receipt authorizes trust, admission,
  or promotion. production_admission stays NOT_EVALUATED by construction,
  and Λ (governance trust) stays Conjecture 1 — untouched by this module
  and by the kernel it replays.
- wall_ms timings are REPORTED, never gating.
"""

from __future__ import annotations

import hashlib
import json
import os
import time

from .scitt_profile import (
    ACTION_TYPES,
    ALLOWED_CLAIMS,
    ENVELOPE_KEYS,
    REQUIRED_CLAIMS,
    SCHEMA,
    HOLD_CHAIN_MISMATCH,
    HOLD_DIGEST_MISMATCH,
    UNSIGNED_HONEST,
    build_scitt_receipt,
    ledger_bytes,
    verify_scitt_receipt,
)
from .schema import (
    GENESIS_PREV,
    SCHEMA_KEYS,
    canonical,
    make_record as _ledger_make_record,
    record_sha256,
    validate_record,
)

__all__ = [
    "CHAIN_KIND",
    "ChainError",
    "GENESIS",
    "LABELS_HONESTY",
    "LAMBDA_STATUS",
    "PRODUCTION_ADMISSION",
    "UNSIGNED_HONEST",
    "build_chain",
    "build_synth_rundir",
    "make_record",
    "normalize_relpath",
    "probe_engines",
    "probe_machine",
    "record_id",
    "replay_record",
    "run_verdict",
    "strict_load",
    "synth_fixture_set",
    "verify_receipts",
]

CHAIN_KIND = "szl-ledger/portability-chain/v1"
GENESIS = "0" * 64
PRODUCTION_ADMISSION = "NOT_EVALUATED"
LAMBDA_STATUS = "Conjecture 1 (open) — untouched by these invariants"

SYNTH_SPEC_FLAGS = (
    "clean_chain",
    "tamper_envelope",
    "forged_chain",
    "rehash_forgery",
    "envelope_only",
    "multi_run",
)

LABELS_HONESTY = {
    "labels": {
        "recorded_verdict": "kernel-computed, embedded verbatim, never a parameter",
        "parity": "recomputed by re-running the kernel on every verify",
        "inputs": "sha256 over strict canonical record bytes, keyed by run-relative POSIX path",
        "self_hash": "sha256 over canonical chain bytes with self_hash blanked",
        "signature": "UNSIGNED_HONEST: this module never signs; anything else fails closed",
        "wall_ms": "reported, never gating",
        "production_admission": "NOT_EVALUATED; no receipt authorizes trust, admission, or promotion",
        "lambda_status": "Conjecture 1 (open) — untouched; no verdict proves or upgrades Λ",
    }
}


class ChainError(Exception):
    """Fail-closed structural error with a stable code."""


def _sha256_hex(data) -> str:
    return hashlib.sha256(data).hexdigest()


def _strict_canon(obj) -> bytes:
    """Canonical bytes via the kernel idiom, refusing NaN/Infinity.

    Delegates ordering/separators/encoding to the kernel's canonical();
    only adds the finite-number refusal so a chain can never seal
    non-finite JSON, and a type refusal so non-JSON values never enter
    canonical bytes.
    """
    try:
        json.dumps(obj, allow_nan=False)
    except ValueError as exc:
        raise ChainError("NONFINITE_REFUSED") from exc
    try:
        return canonical(obj)
    except TypeError as exc:
        raise ChainError("CANON_TYPE_REFUSED") from exc


def _bad_constant(name):
    raise ChainError("STRICT_LOAD_NONFINITE")


def strict_load(text):
    """JSON load refusing duplicate keys, NaN and Infinity. Fail-closed."""

    def _no_dupes(pairs):
        seen = set()
        for key, _ in pairs:
            if key in seen:
                raise ChainError("STRICT_LOAD_DUPLICATE_KEY")
            seen.add(key)
        return dict(pairs)

    if not isinstance(text, str):
        raise ChainError("STRICT_LOAD_MALFORMED")
    try:
        return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_bad_constant)
    except ChainError:
        raise
    except Exception as exc:
        raise ChainError("STRICT_LOAD_MALFORMED") from exc


def normalize_relpath(path) -> str:
    """Run-relative POSIX path; backslashes normalized, drives refused."""
    if not isinstance(path, str) or not path:
        raise ChainError("RELPATH_MALFORMED")
    if ":" in path:
        raise ChainError("RELPATH_DRIVE_PREFIX_REFUSED")
    if path.startswith("/") or path.startswith("\\"):
        raise ChainError("RELPATH_ABSOLUTE_REFUSED")
    norm = path.replace("\\", "/")
    if norm.startswith("/"):
        raise ChainError("RELPATH_ABSOLUTE_REFUSED")
    parts = norm.split("/")
    if ".." in parts:
        raise ChainError("RELPATH_TRAVERSAL_REFUSED")
    if any(part == "" for part in parts):
        raise ChainError("RELPATH_MALFORMED")
    return norm


def run_verdict(envelope, records=None):
    """RUN the kernel and return its verdict as a plain JSON-safe dict.

    The verdict is the kernel's own SCITTVerifyResult projected verbatim
    (verdict/reason/details); nothing is coerced, summarized, or upgraded.
    """
    result = verify_scitt_receipt(envelope, records=records)
    return {"verdict": result.verdict, "reason": result.reason, "details": dict(result.details)}


def _validate_records(value, where):
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise ChainError(where + ":RECORDS_MALFORMED")
    for record in value:
        if not isinstance(record, dict):
            raise ChainError(where + ":RECORDS_ENTRY_MALFORMED")
    return list(value)


def _validate_record_shape(record, where):
    if not isinstance(record, dict):
        raise ChainError(where + ":RECORD_MALFORMED")
    for field in ("relpath", "envelope", "records", "recorded_verdict"):
        if field not in record:
            raise ChainError(where + ":RECORD_MISSING_FIELD:" + field)
    normalize_relpath(record["relpath"])
    if not isinstance(record["envelope"], dict):
        raise ChainError(where + ":RECORD_ENVELOPE_MALFORMED")
    _validate_records(record["records"], where)
    if not isinstance(record["recorded_verdict"], dict):
        raise ChainError(where + ":RECORD_VERDICT_MALFORMED")


def make_record(relpath, envelope, records=None):
    """Build a record by RUNNING the kernel. No verdict parameter."""
    rel = normalize_relpath(relpath)
    if not isinstance(envelope, dict):
        raise ChainError("RECORD_ENVELOPE_MALFORMED")
    checked_records = _validate_records(records, "RECORD")
    verdict = run_verdict(envelope, checked_records)
    return {
        "relpath": rel,
        "envelope": envelope,
        "records": checked_records,
        "recorded_verdict": verdict,
    }


def record_id(record) -> str:
    """Deterministic record identity: sha256 over strict canonical bytes."""
    _validate_record_shape(record, "RECORD")
    return _sha256_hex(_strict_canon(record))


def replay_record(record):
    """Re-run the kernel in-package and COMPUTE parity. Never trusted."""
    _validate_record_shape(record, "REPLAY")
    replayed = run_verdict(record["envelope"], record["records"])
    parity = canonical(replayed) == canonical(record["recorded_verdict"])
    return {"relpath": record["relpath"], "parity": bool(parity), "replayed_verdict": replayed}


def _validate_spec(spec, where):
    if not isinstance(spec, dict):
        raise ChainError(where + ":SPEC_MALFORMED")
    for flag in SYNTH_SPEC_FLAGS:
        if flag not in spec:
            raise ChainError(where + ":SPEC_MISSING_FLAG:" + flag)
        if not isinstance(spec[flag], bool):
            raise ChainError(where + ":SPEC_FLAG_NOT_BOOL:" + flag)
    for key in spec:
        if key not in SYNTH_SPEC_FLAGS:
            raise ChainError(where + ":SPEC_UNKNOWN_FLAG:" + key)


def build_chain(records, spec, prev=GENESIS):
    """Seal records into an honest unsigned chain."""
    _validate_spec(spec, "BUILD")
    if not isinstance(records, (list, tuple)) or len(records) == 0:
        raise ChainError("BUILD:NO_RECORDS")
    if not isinstance(prev, str) or len(prev) != 64:
        raise ChainError("BUILD:PREV_MALFORMED")
    seen = set()
    inputs = {}
    checked = []
    for record in records:
        _validate_record_shape(record, "BUILD")
        rel = record["relpath"]
        if rel in seen:
            raise ChainError("BUILD:DUPLICATE_RELPATH:" + rel)
        seen.add(rel)
        checked.append(record)
        inputs[rel] = _sha256_hex(_strict_canon(record))
    chain = {
        "kind": CHAIN_KIND,
        "spec": spec,
        "inputs": inputs,
        "records": checked,
        "prev": prev,
        "signature": UNSIGNED_HONEST,
        "production_admission": PRODUCTION_ADMISSION,
        "lambda_status": LAMBDA_STATUS,
        "labels": LABELS_HONESTY["labels"],
        "self_hash": "",
    }
    chain["self_hash"] = _sha256_hex(_strict_canon(chain))
    return chain


def _hash_is_hex64(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def verify_receipts(chain):
    """Fail-closed, probe-free verification: re-render bundle, re-run kernel."""
    t0 = time.monotonic()
    fail_reasons = []

    def verdict(decision):
        return {
            "decision": decision,
            "fail_reasons": fail_reasons,
            "n_audited": n_audited,
            "parity_pass": parity_pass,
            "wall_ms": reported_ms,
            "production_admission": PRODUCTION_ADMISSION,
            "lambda_status": LAMBDA_STATUS,
        }

    n_audited = 0
    parity_pass = 0
    reported_ms = None

    if not isinstance(chain, dict):
        raise ChainError("VERIFY:CHAIN_MALFORMED")
    if chain.get("kind") != CHAIN_KIND:
        raise ChainError("VERIFY:KIND_MISMATCH")
    if chain.get("signature") != UNSIGNED_HONEST:
        fail_reasons.append("SIGNATURE_NOT_UNSIGNED_HONEST")

    spec = chain.get("spec")
    inputs = chain.get("inputs")
    records = chain.get("records")
    prev = chain.get("prev")
    self_hash = chain.get("self_hash")

    spec_ok = True
    try:
        _validate_spec(spec, "VERIFY")
    except ChainError as exc:
        spec_ok = False
        fail_reasons.append(str(exc))
    if not _hash_is_hex64(prev or ""):
        fail_reasons.append("PREV_MALFORMED")
    if not _hash_is_hex64(self_hash or ""):
        fail_reasons.append("SELF_HASH_MALFORMED")

    recomputed = dict(chain) if isinstance(chain, dict) else {}
    if recomputed:
        recomputed["self_hash"] = ""
        try:
            expect = _sha256_hex(_strict_canon(recomputed))
        except ChainError as exc:
            expect = None
            fail_reasons.append("CHAIN_NONFINITE:" + str(exc))
        if expect is not None and self_hash != expect:
            fail_reasons.append("SELF_HASH_MISMATCH")

    if not isinstance(inputs, dict):
        fail_reasons.append("INPUTS_MALFORMED")
    if not isinstance(records, list) or not records:
        fail_reasons.append("RECORDS_MALFORMED")
        records = []

    seen = set()
    for index, record in enumerate(records):
        where = "VERIFY:RECORD[%d]" % index
        try:
            _validate_record_shape(record, where)
        except ChainError as exc:
            fail_reasons.append(str(exc))
            continue
        rel = record["relpath"]
        if rel in seen:
            fail_reasons.append(where + ":DUPLICATE_RELPATH")
            continue
        seen.add(rel)
        n_audited += 1
        try:
            rendered = _sha256_hex(_strict_canon(record))
        except ChainError as exc:
            fail_reasons.append(where + ":NONFINITE:" + str(exc))
            continue
        if not isinstance(inputs, dict) or inputs.get(rel) != rendered:
            fail_reasons.append(where + ":INPUT_HASH_MISMATCH")
            continue
        try:
            outcome = replay_record(record)
        except ChainError as exc:
            fail_reasons.append(where + ":REPLAY:" + str(exc))
            continue
        if outcome["parity"]:
            parity_pass += 1
        else:
            fail_reasons.append(where + ":PARITY_FAIL")

    if spec_ok and isinstance(inputs, dict) and seen:
        for rel in inputs:
            if rel not in seen:
                fail_reasons.append("VERIFY:INPUT_ORPHAN:" + str(rel))

    reported_ms = round((time.monotonic() - t0) * 1000.0, 3)
    decision = "VERIFIED" if not fail_reasons else "REJECTED"
    return verdict(decision)


def _synth_chain():
    """Deterministic genesis-linked 3-record ledger chain (kernel builder)."""
    chain = []
    prev = GENESIS_PREV
    for type_, id_, ts, payload in (
        ("lap.receipt", "c1", "2026-11-23T00:00:00Z", {"n": 1}),
        ("lap.receipt", "c2", "2026-11-23T00:01:00Z", {"n": 2}),
        ("absorb.receipt", "c3", "2026-11-23T00:02:00Z", {"n": 3}),
    ):
        record = _ledger_make_record(type_, id_, ts, prev, payload)
        chain.append(record)
        prev = record["record_sha256"]
    return chain


def synth_fixture_set(spec):
    """Deterministic fixtures chosen by bool flags.

    Every fixture is fully offline and crypto-free: the SCITT profile tier
    is UNSIGNED_HONEST by construction, so verdicts replay identically in
    every environment. Honest HOLD_* verdicts (tamper, forgery, repaired
    rehash) are valid recorded evidence — reproducing them is a parity
    PASS, never a manufactured green. The envelope_only fixture records the
    kernel's own disclosed limit (ACCEPT with linkage "envelope-only")
    verbatim, never upgraded to chain linkage.
    """
    _validate_spec(spec, "SYNTH")
    fixtures = []
    if spec["clean_chain"]:
        chain = _synth_chain()
        fixtures.append(("clean", build_scitt_receipt(chain), chain))
    if spec["tamper_envelope"]:
        chain = _synth_chain()
        envelope = build_scitt_receipt(chain)
        envelope["claims"]["terminal_ts"] = "2020-01-01T00:00:00Z"
        fixtures.append(("tampered", envelope, chain))
    if spec["forged_chain"]:
        chain = _synth_chain()
        envelope = build_scitt_receipt(chain)
        forged = [_ledger_make_record("lap.receipt", "x1", "2026-11-23T00:00:00Z", GENESIS_PREV, {"n": 1})]
        fixtures.append(("forged", envelope, forged))
    if spec["rehash_forgery"]:
        # tamper-and-rehash: repair BOTH local digests; only the chain
        # linkage can (and must) still fail closed — the kernel's own
        # deepest negative control, mirrored here.
        chain = _synth_chain()
        envelope = build_scitt_receipt(chain)
        envelope["claims"]["terminal_ts"] = "2020-01-01T00:00:00Z"
        from .scitt_profile import _payload_projection

        envelope["claims"]["payload_sha256"] = _sha256_hex(canonical(_payload_projection(envelope["claims"])))
        envelope["evidence_sha256"] = "sha256:" + _sha256_hex(canonical(envelope["claims"]))
        fixtures.append(("rehash", envelope, chain))
    if spec["envelope_only"]:
        chain = _synth_chain()
        fixtures.append(("envonly", build_scitt_receipt(chain), None))
    if spec["multi_run"]:
        chain = _synth_chain()
        fixtures.append(("clean-run2", build_scitt_receipt(chain), chain))
    if not fixtures:
        raise ChainError("SYNTH:NO_FIXTURES_SELECTED")
    return fixtures


def build_synth_rundir(root, spec):
    """Render fixture files under root/runs/<name>/ and return records.

    Returns (records, relpaths). The ledger chain is rendered as the exact
    JSONL bytes ledger_bytes writes (the kernel's own serialization); the
    envelope is rendered as strict canonical bytes. relpaths are
    run-relative POSIX paths and the records embed the same inputs they
    render, so replay never depends on the filesystem.
    """
    fixtures = synth_fixture_set(spec)
    if not isinstance(root, str) or not root:
        raise ChainError("SYNTH:ROOT_MALFORMED")
    records = []
    relpaths = []
    for name, envelope, chain in fixtures:
        rel_env = "runs/%s/envelope.json" % name
        path_env = os.path.join(root, rel_env.replace("/", os.sep))
        os.makedirs(os.path.dirname(path_env), exist_ok=True)
        with open(path_env, "wb") as handle:
            handle.write(_strict_canon(envelope))
        relpaths.append(rel_env)
        if chain is not None:
            rel_ledger = "runs/%s/ledger.jsonl" % name
            path_ledger = os.path.join(root, rel_ledger.replace("/", os.sep))
            with open(path_ledger, "wb") as handle:
                handle.write(ledger_bytes(chain))
            relpaths.append(rel_ledger)
        records.append(
            make_record("runs/%s/receipt.json" % name, envelope, records=chain)
        )
    return records, relpaths


def probe_engines():
    """MEASURE the kernel's own deterministic controls c1-c10.

    Probes are measurements, not assertions of quality: each control
    reports ok honestly. Every probe is offline and crypto-free (the SCITT
    tier is UNSIGNED_HONEST by construction), so the set replays
    identically in every environment.
    """
    probes = []

    def measure(pid, fn):
        try:
            ok, detail = fn()
        except Exception as exc:  # noqa: BLE001 - probe must never crash the bundle
            ok, detail = False, "EXC:" + type(exc).__name__
        probes.append({"probe": pid, "ok": bool(ok), "detail": str(detail)})

    def _c1():
        obj = {"b": 1, "a": 2}
        one = canonical(obj)
        two = canonical(obj)
        return one == two and isinstance(one, bytes), "canon_determinism"

    def _c2():
        return canonical({"b": 1, "a": 2}) == b'{"a":2,"b":1}', "canon_sorted_compact"

    def _c3():
        record = _ledger_make_record("lap.receipt", "t1", "ts", GENESIS_PREV, {"k": 1})
        body = {k: v for k, v in record.items() if k != "record_sha256"}
        expect = hashlib.sha256(canonical(body)).hexdigest()
        return record["record_sha256"] == expect == record_sha256(record), "record_sha256_idiom"

    def _c4():
        chain = _synth_chain()
        ok = all(validate_record(dict(r)) for r in chain)
        linked = chain[1]["prev_sha256"] == chain[0]["record_sha256"]
        return ok and linked and chain[0]["prev_sha256"] == GENESIS_PREV, "chain_replays_genesis_linked"

    def _c5():
        chain = _synth_chain()
        bad = dict(chain[0], payload={"n": 99})
        try:
            validate_record(bad)
        except Exception:  # noqa: BLE001 - the kernel raises LedgerError (a ValueError)
            return True, "tampered_payload_fails_closed"
        return False, "tamper_accepted"

    def _c6():
        chain = _synth_chain()
        res = verify_scitt_receipt(build_scitt_receipt(chain), records=chain)
        return res.ok() and res.details["linkage"] == "chain", "clean_accept_with_linkage"

    def _c7():
        chain = _synth_chain()
        envelope = build_scitt_receipt(chain)
        envelope["claims"]["terminal_ts"] = "2020-01-01T00:00:00Z"
        res = verify_scitt_receipt(envelope, records=chain)
        return res.reason == HOLD_DIGEST_MISMATCH, "tampered_claim:" + res.reason

    def _c8():
        chain = _synth_chain()
        envelope = build_scitt_receipt(chain)
        forged = [_ledger_make_record("lap.receipt", "x1", "2026-11-23T00:00:00Z", GENESIS_PREV, {"n": 1})]
        res = verify_scitt_receipt(envelope, records=forged)
        return res.reason == HOLD_CHAIN_MISMATCH, "forged_linkage:" + res.reason

    def _c9():
        chain = _synth_chain()
        res = verify_scitt_receipt(build_scitt_receipt(chain))
        return (
            res.ok() and res.details["linkage"] == "envelope-only",
            "envelope_only_limit_disclosed_never_upgraded",
        )

    def _c10():
        return (
            len(ENVELOPE_KEYS) == 9
            and tuple(REQUIRED_CLAIMS) == tuple(ALLOWED_CLAIMS)
            and len(ALLOWED_CLAIMS) == 10
            and len(ACTION_TYPES) == 1
            and SCHEMA == "szl.ledger-scitt/v1"
            and len(SCHEMA_KEYS) == 7,
            "registry_complete",
        )

    measure("c1_canon_determinism", _c1)
    measure("c2_canon_sorted_compact", _c2)
    measure("c3_record_sha256_idiom", _c3)
    measure("c4_chain_replays_genesis_linked", _c4)
    measure("c5_tampered_payload_fails_closed", _c5)
    measure("c6_clean_accept_with_linkage", _c6)
    measure("c7_tampered_claim_digest_mismatch", _c7)
    measure("c8_forged_linkage_chain_mismatch", _c8)
    measure("c9_envelope_only_limit_disclosed", _c9)
    measure("c10_registry_complete", _c10)

    return {
        "probes": probes,
        "n_total": len(probes),
        "n_ok": sum(1 for p in probes if p["ok"]),
        "all_ok": all(p["ok"] for p in probes),
    }


def probe_machine():
    """Machine facts, number-or-UNAVAILABLE. Reported, never gating."""
    cpu = os.cpu_count()
    if isinstance(cpu, int) and cpu > 0:
        cpu_report = cpu
    else:
        cpu_report = "UNAVAILABLE"
    ram_report = "UNAVAILABLE"  # no stdlib RAM probe; honest unavailable
    return {"cpu": cpu_report, "ram": ram_report}
