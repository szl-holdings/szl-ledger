# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar
"""SZL JSON profile of IETF SCITT AI-Agent Action Receipts for ledger runs.

This module implements a JSON profile of IETF
``draft-noa-scitt-ai-agent-receipt-01`` (AI-Agent Action Receipts, Aug 2026,
Standards Track) layered on the szl-ledger append-only JSONL chain. An AI
agent (the ledger validator) acts - it replays a szl.ledger/v1 chain record
by record, checking the SHA-256 linkage from the 64-zero genesis - and that
action is expressed as a SCITT-shaped claim set: issuer (``iss``), subject
(``sub``), a unique action identifier (``cti``), the action type, and the
sealed content of the action. The draft's COSE profile is not implemented
here; this is a JSON profile carrying the same claim roles, exactly like the
estate AIR profile in szl-evidence-core, the witness profile in
szl-ci-witness and the comparison profile in szl-crosscheck.

Deny-first verifier. Every claim the verifier accepts is listed in
ALLOWED_CLAIMS and every envelope key in ENVELOPE_KEYS. Anything outside an
allowlist fails closed with a SCITT_HOLD_* verdict. When the validated
record list is supplied, the verifier replays the whole chain itself and
recomputes the terminal hash, the record count, the terminal record's type
and timestamp and the file digest; an envelope whose claims disagree with
the chain it claims to seal fails closed. A tamper-and-rehash attack that
repairs every local digest still fails on that linkage.

Honesty boundary: receipts remain UNSIGNED_HONEST. This module does not
sign, does not implement COSE/CBOR, is not a transparency service, and never
turns an accepted envelope into a statement that the ledger file on disk is
trusted, unmodified, or authoritative. Without the record list the verifier
can only check local shape and digests, and says so.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, Final, List, Tuple

from .schema import GENESIS_PREV, SCHEMA_VERSION, LedgerError, canonical, validate_record

SCHEMA: Final[str] = "szl.ledger-scitt/v1"
SCITT_PROFILE: Final[str] = "https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/"
CANON_PROFILE: Final[str] = "szl.ledger/v1-canonical"
UNSIGNED_HONEST: Final[str] = "UNSIGNED_HONEST"

VER_ACCEPT: Final[str] = "SCITT_ACCEPT_DETAILS_ONLY"
VER_HOLD: Final[str] = "SCITT_HOLD"

HOLD_SCHEMA_UNKNOWN: Final[str] = "SCITT_HOLD_SCHEMA_UNKNOWN"
HOLD_PROFILE_UNSUPPORTED: Final[str] = "SCITT_HOLD_PROFILE_UNSUPPORTED"
HOLD_UNKNOWN_ENVELOPE_KEY: Final[str] = "SCITT_HOLD_UNKNOWN_ENVELOPE_KEY"
HOLD_UNKNOWN_CLAIM: Final[str] = "SCITT_HOLD_UNKNOWN_CLAIM"
HOLD_ACTION_TYPE_UNKNOWN: Final[str] = "SCITT_HOLD_ACTION_TYPE_UNKNOWN"
HOLD_REQUIRED_FIELD_MISSING: Final[str] = "SCITT_HOLD_REQUIRED_FIELD_MISSING"
HOLD_NON_JSON_VALUE: Final[str] = "SCITT_HOLD_NON_JSON_VALUE"
HOLD_CREDENTIAL_IN_PAYLOAD: Final[str] = "SCITT_HOLD_CREDENTIAL_IN_PAYLOAD"
HOLD_LEDGER_SCHEMA_UNKNOWN: Final[str] = "SCITT_HOLD_LEDGER_SCHEMA_UNKNOWN"
HOLD_COUNT_INVALID: Final[str] = "SCITT_HOLD_COUNT_INVALID"
HOLD_TERMINAL_MALFORMED: Final[str] = "SCITT_HOLD_TERMINAL_MALFORMED"
HOLD_DIGEST_MISMATCH: Final[str] = "SCITT_HOLD_PAYLOAD_DIGEST_MISMATCH"
HOLD_CTI_MISMATCH: Final[str] = "SCITT_HOLD_CTI_MISMATCH"
HOLD_TIER_MISMATCH: Final[str] = "SCITT_HOLD_TIER_MISMATCH"
HOLD_SIGNATURE_UNEXPECTED: Final[str] = "SCITT_HOLD_SIGNATURE_UNEXPECTED"
HOLD_CHAIN_MISMATCH: Final[str] = "SCITT_HOLD_CHAIN_MISMATCH"

# Envelope allowlist: exactly the keys build_scitt_receipt emits. Any other
# key fails closed with SCITT_HOLD_UNKNOWN_ENVELOPE_KEY.
ENVELOPE_KEYS: Final[Tuple[str, ...]] = (
    "schema",
    "scitt_profile",
    "action_type",
    "canonicalization",
    "algorithm",
    "claims",
    "evidence_sha256",
    "tier",
    "signature",
)

ACTION_TYPES: Final[Tuple[str, ...]] = (
    "ledger.validation/v1",
)

LEDGER_SCHEMAS: Final[Tuple[str, ...]] = (SCHEMA_VERSION,)

REQUIRED_CLAIMS: Final[Tuple[str, ...]] = (
    "iss",
    "sub",
    "cti",
    "ledger_schema",
    "record_count",
    "terminal",
    "terminal_type",
    "terminal_ts",
    "file_sha256",
    "payload_sha256",
)
# Claim allowlist: exactly REQUIRED_CLAIMS. An injected unknown claim fails
# closed with SCITT_HOLD_UNKNOWN_CLAIM.
ALLOWED_CLAIMS: Final[Tuple[str, ...]] = REQUIRED_CLAIMS

# Credential fragments never allowed inside a receipt payload.
_CREDENTIAL_FRAGMENTS: Final[Tuple[str, ...]] = (
    "ghp_", "gho_", "ghu_", "ghs_", "github_pat_", "hf_", "sk-", "AKIA", "xoxb-", "Bearer ",
)

_HEX64 = set("0123456789abcdef")


@dataclass(frozen=True)
class SCITTVerifyResult:
    """Local verification outcome; never a trust or appraisal result."""

    verdict: str
    reason: str
    details: Dict[str, Any]

    def ok(self) -> bool:
        return self.verdict == VER_ACCEPT


def _sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _is_hex64(v: object) -> bool:
    return isinstance(v, str) and len(v) == 64 and set(v) <= _HEX64


def _json_safe(o: Any) -> bool:
    try:
        json.dumps(o, allow_nan=False)
    except (TypeError, ValueError):
        return False
    return True


def _scan_credentials(o: Any) -> str | None:
    """Return the first credential fragment found in any string value."""
    if isinstance(o, str):
        for frag in _CREDENTIAL_FRAGMENTS:
            if frag in o:
                return frag
    elif isinstance(o, dict):
        for v in o.values():
            found = _scan_credentials(v)
            if found:
                return found
    elif isinstance(o, (list, tuple)):
        for v in o:
            found = _scan_credentials(v)
            if found:
                return found
    return None


def ledger_bytes(records: List[Dict[str, Any]]) -> bytes:
    """The exact JSONL bytes append_event writes for a record list."""
    return "".join(
        json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n" for r in records
    ).encode("utf-8")


def _payload_projection(claims: Dict[str, Any]) -> Dict[str, Any]:
    """The claim subset covered by payload_sha256."""
    keys = ("file_sha256", "ledger_schema", "record_count", "sub",
            "terminal", "terminal_ts", "terminal_type")
    return {k: claims[k] for k in keys if k in claims}


def replay_chain(records: object) -> List[Dict[str, Any]]:
    """Fail-closed full-chain replay of a record list (no file I/O)."""
    if not isinstance(records, (list, tuple)) or not records:
        raise LedgerError("records must be a non-empty list of ledger records")
    out: List[Dict[str, Any]] = []
    for i, record in enumerate(records):
        prev = None if i == 0 else out[-1]["record_sha256"]
        validate_record(record, prev=prev)
        if i == 0 and record["prev_sha256"] != GENESIS_PREV:
            raise LedgerError("first record is not genesis")
        out.append(record)
    return out


def build_scitt_receipt(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Project one validated ledger run into a SCITT-shaped receipt.

    The chain is replayed here, fail closed: a broken or empty chain raises
    LedgerError (a ValueError) and no receipt is emitted.
    """
    chain = replay_chain(records)
    terminal_record = chain[-1]
    claims: Dict[str, Any] = {
        "iss": "szl-ledger",
        "sub": SCHEMA_VERSION,
        "ledger_schema": terminal_record["schema"],
        "record_count": len(chain),
        "terminal": terminal_record["record_sha256"],
        "terminal_type": terminal_record["type"],
        "terminal_ts": terminal_record["ts"],
        "file_sha256": _sha256_hex(ledger_bytes(chain)),
    }
    claims["cti"] = f"{claims['sub']}#terminal={claims['terminal'][:16]}#records={claims['record_count']}"
    if not _json_safe(claims):
        raise LedgerError("claims contain a non-JSON value")
    leak = _scan_credentials(claims)
    if leak:
        raise LedgerError(f"credential fragment {leak!r} refused in receipt claims")
    claims["payload_sha256"] = _sha256_hex(canonical(_payload_projection(claims)))
    envelope: Dict[str, Any] = {
        "schema": SCHEMA,
        "scitt_profile": SCITT_PROFILE,
        "action_type": ACTION_TYPES[0],
        "canonicalization": CANON_PROFILE,
        "algorithm": "sha256",
        "claims": claims,
        "evidence_sha256": "sha256:" + _sha256_hex(canonical(claims)),
        "tier": UNSIGNED_HONEST,
        "signature": None,
    }
    return envelope


def verify_scitt_receipt(
    envelope: object,
    *,
    records: List[Dict[str, Any]] | None = None,
    strict_envelope: bool = True,
) -> SCITTVerifyResult:
    """Deny-first local verification of a SCITT-shaped ledger receipt.

    ``records`` is optional linkage evidence: when supplied, the whole chain
    is replayed and the terminal hash, record count, terminal type and
    timestamp and the file digest are all recomputed; any disagreement fails
    closed. Without it the verdict is local shape-and-digest only, never an
    attestation of any ledger file on disk.
    """
    def hold(reason: str) -> SCITTVerifyResult:
        return SCITTVerifyResult(VER_HOLD, reason, {})

    if not isinstance(envelope, dict):
        return hold(HOLD_SCHEMA_UNKNOWN)
    if envelope.get("schema") != SCHEMA:
        return hold(HOLD_SCHEMA_UNKNOWN)
    if strict_envelope:
        unknown = sorted(set(envelope) - set(ENVELOPE_KEYS))
        if unknown:
            return hold(HOLD_UNKNOWN_ENVELOPE_KEY)
    if envelope.get("scitt_profile") != SCITT_PROFILE:
        return hold(HOLD_PROFILE_UNSUPPORTED)
    if envelope.get("action_type") not in ACTION_TYPES:
        return hold(HOLD_ACTION_TYPE_UNKNOWN)
    if envelope.get("tier") != UNSIGNED_HONEST:
        return hold(HOLD_TIER_MISMATCH)
    if envelope.get("signature") is not None:
        return hold(HOLD_SIGNATURE_UNEXPECTED)

    claims = envelope.get("claims")
    if not isinstance(claims, dict):
        return hold(HOLD_REQUIRED_FIELD_MISSING)
    unknown = sorted(set(claims) - set(ALLOWED_CLAIMS))
    if unknown:
        return hold(HOLD_UNKNOWN_CLAIM)
    missing = [k for k in REQUIRED_CLAIMS if k not in claims]
    if missing:
        return hold(HOLD_REQUIRED_FIELD_MISSING)
    if not _json_safe(claims):
        return hold(HOLD_NON_JSON_VALUE)
    for key in ("iss", "sub", "cti", "ledger_schema", "terminal_type", "terminal_ts"):
        if not isinstance(claims[key], str) or not claims[key]:
            return hold(HOLD_NON_JSON_VALUE)
    if claims["ledger_schema"] not in LEDGER_SCHEMAS:
        return hold(HOLD_LEDGER_SCHEMA_UNKNOWN)
    count = claims["record_count"]
    if type(count) is not int or isinstance(count, bool) or count < 1:
        return hold(HOLD_COUNT_INVALID)
    for key in ("terminal", "file_sha256", "payload_sha256"):
        if not _is_hex64(claims[key]):
            return hold(HOLD_TERMINAL_MALFORMED)
    leak = _scan_credentials(claims)
    if leak:
        return hold(HOLD_CREDENTIAL_IN_PAYLOAD)

    if claims["payload_sha256"] != _sha256_hex(canonical(_payload_projection(claims))):
        return hold(HOLD_DIGEST_MISMATCH)
    expected_cti = (f"{claims['sub']}#terminal={claims['terminal'][:16]}"
                    f"#records={claims['record_count']}")
    if claims["cti"] != expected_cti:
        return hold(HOLD_CTI_MISMATCH)
    if envelope.get("evidence_sha256") != "sha256:" + _sha256_hex(canonical(claims)):
        return hold(HOLD_DIGEST_MISMATCH)

    if records is not None:
        try:
            chain = replay_chain(records)
        except (LedgerError, ValueError, TypeError):
            return hold(HOLD_CHAIN_MISMATCH)
        terminal_record = chain[-1]
        if (claims["ledger_schema"] != terminal_record["schema"]
                or claims["record_count"] != len(chain)
                or claims["terminal"] != terminal_record["record_sha256"]
                or claims["terminal_type"] != terminal_record["type"]
                or claims["terminal_ts"] != terminal_record["ts"]
                or claims["file_sha256"] != _sha256_hex(ledger_bytes(chain))):
            return hold(HOLD_CHAIN_MISMATCH)

    return SCITTVerifyResult(VER_ACCEPT, "local shape and digests recomputed", {
        "cti": claims["cti"],
        "record_count": claims["record_count"],
        "action_type": envelope["action_type"],
        "linkage": "chain" if records is not None else "envelope-only",
        "tier": UNSIGNED_HONEST,
    })


def run_conformance() -> Dict[str, Any]:
    """Sealed negative-conformance run: every mutated receipt class must fail closed.

    Wall-clock-free: the receipt carries a digest of the case table only.
    """
    chain = [
        {"schema": SCHEMA_VERSION, "type": "lap.receipt", "id": "c1",
         "ts": "2026-11-23T00:00:00Z", "prev_sha256": GENESIS_PREV,
         "payload": {"n": 1}},
        {"schema": SCHEMA_VERSION, "type": "lap.receipt", "id": "c2",
         "ts": "2026-11-23T00:01:00Z", "prev_sha256": None,
         "payload": {"n": 2}},
        {"schema": SCHEMA_VERSION, "type": "absorb.receipt", "id": "c3",
         "ts": "2026-11-23T00:02:00Z", "prev_sha256": None,
         "payload": {"n": 3}},
    ]
    # Build the real chain linkage deterministically (make_record is canonical).
    from .schema import make_record

    built: List[Dict[str, Any]] = []
    prev = GENESIS_PREV
    for tmpl in chain:
        built.append(make_record(tmpl["type"], tmpl["id"], tmpl["ts"], prev, tmpl["payload"]))
        prev = built[-1]["record_sha256"]
    chain = built
    good = build_scitt_receipt(chain)

    cases = [
        ("schema-unknown", lambda e: {**e, "schema": "other/v9"}, HOLD_SCHEMA_UNKNOWN),
        ("profile-unsupported", lambda e: {**e, "scitt_profile": "https://example.invalid/x"}, HOLD_PROFILE_UNSUPPORTED),
        ("action-type-unknown", lambda e: {**e, "action_type": "ledger.other/v1"}, HOLD_ACTION_TYPE_UNKNOWN),
        ("envelope-key-unknown", lambda e: {**e, "extra_key": 1}, HOLD_UNKNOWN_ENVELOPE_KEY),
        ("claim-unknown", lambda e: {**e, "claims": {**e["claims"], "x_new_claim": "1"}}, HOLD_UNKNOWN_CLAIM),
        ("claim-missing", lambda e: {**e, "claims": {k: v for k, v in e["claims"].items() if k != "terminal"}}, HOLD_REQUIRED_FIELD_MISSING),
        ("non-json-value", lambda e: {**e, "claims": {**e["claims"], "record_count": float("nan")}}, HOLD_NON_JSON_VALUE),
        ("credential-in-payload", lambda e: {**e, "claims": {**e["claims"], "terminal_type": "ghp_leak"}}, HOLD_CREDENTIAL_IN_PAYLOAD),
        ("ledger-schema-unknown", lambda e: {**e, "claims": {**e["claims"], "ledger_schema": "szl.ledger/v9"}}, HOLD_LEDGER_SCHEMA_UNKNOWN),
        ("count-invalid", lambda e: {**e, "claims": {**e["claims"], "record_count": 0}}, HOLD_COUNT_INVALID),
        ("terminal-malformed", lambda e: {**e, "claims": {**e["claims"], "terminal": "zz" * 32}}, HOLD_TERMINAL_MALFORMED),
        ("payload-digest-mismatch", lambda e: {**e, "claims": {**e["claims"], "terminal_ts": "2026-01-01T00:00:00Z"}}, HOLD_DIGEST_MISMATCH),
        ("cti-mismatch", lambda e: {**e, "claims": {**e["claims"], "cti": "other#x"}}, HOLD_CTI_MISMATCH),
        ("tier-fabricated", lambda e: {**e, "tier": "ED25519_OPAQUE"}, HOLD_TIER_MISMATCH),
        ("signature-unexpected", lambda e: {**e, "signature": {"alg": "fake"}}, HOLD_SIGNATURE_UNEXPECTED),
    ]

    rows: List[str] = []
    all_rejected = True
    import copy
    for name, fn, expected in cases:
        env = fn(copy.deepcopy(good))
        res = verify_scitt_receipt(env, records=chain)
        rejected = res.verdict == VER_HOLD and res.reason == expected
        all_rejected = all_rejected and rejected
        rows.append(f"{name}:{res.reason}:{'REJECTED' if rejected else 'LEAKED'}")

    # Tamper-and-rehash: flip the terminal timestamp claim, repair BOTH local
    # digests (payload_sha256 and evidence_sha256); the chain linkage must
    # still fail closed. Local self-consistency must never be enough.
    evil = copy.deepcopy(good)
    evil["claims"]["terminal_ts"] = "2020-01-01T00:00:00Z"
    evil["claims"]["payload_sha256"] = _sha256_hex(canonical(_payload_projection(evil["claims"])))
    evil["evidence_sha256"] = "sha256:" + _sha256_hex(canonical(evil["claims"]))
    res = verify_scitt_receipt(evil, records=chain)
    rejected = res.reason == HOLD_CHAIN_MISMATCH
    all_rejected = all_rejected and rejected
    rows.append(f"tamper-and-rehash:{res.reason}:{'REJECTED' if rejected else 'LEAKED'}")

    # Forged chain: a different valid chain must fail the linkage.
    forged_chain = [
        make_record("lap.receipt", "x1", "2026-11-23T00:00:00Z", GENESIS_PREV, {"n": 1}),
    ]
    res = verify_scitt_receipt(good, records=forged_chain)
    rejected = res.reason == HOLD_CHAIN_MISMATCH
    all_rejected = all_rejected and rejected
    rows.append(f"chain-forged:{res.reason}:{'REJECTED' if rejected else 'LEAKED'}")

    # Tampered chain: a mutated payload (unrepaired) must fail the replay.
    bad_chain = copy.deepcopy(chain)
    bad_chain[0] = dict(bad_chain[0], payload={"n": 99})
    res = verify_scitt_receipt(good, records=bad_chain)
    rejected = res.reason == HOLD_CHAIN_MISMATCH
    all_rejected = all_rejected and rejected
    rows.append(f"chain-tampered:{res.reason}:{'REJECTED' if rejected else 'LEAKED'}")

    # The unmutated envelope must verify with full linkage.
    good_ok = verify_scitt_receipt(good, records=chain).ok()
    rows.append(f"unmutated:{'OK' if good_ok else 'LEAKED'}:{'ACCEPTED' if good_ok else 'REJECTED'}")
    digest = _sha256_hex("\n".join(rows).encode("utf-8"))
    return {
        "schema": "szl.ledger-scitt-conformance/v1",
        "scitt_profile": SCITT_PROFILE,
        "mutation_cases": len(cases) + 3,
        "all_mutations_rejected": all_rejected,
        "unmutated_accepted": good_ok,
        "digest": digest,
        "wall_clock_free": True,
        "payload_note": "digest-sealed; no raw envelope carried",
    }
