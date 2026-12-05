# PROPOSE: szl-governed-receipt-profile/v1 adapter design

- **Status:** PROPOSE-ONLY design document. No runtime code, schema, or verifier changes in this PR. Stays OPEN for owner adjudication.
- **Profile:** szl-governed-receipt-profile/v1, hosted at governed-receipt-spec docs/szl-receipt-v1-profile.md (PR #66, squash tip 126a16e370447cd43828c424cfc51f011f4f38a0).
- **Design provenance:** OUROBOROS lane-C Kimi advisory nonces DPASSC1-DESIGN-7a4e19 (unified design), DPASSC2R-RECONCILE-4d9f2a (reconciliation ruling: profile over format), DPASSC3-ADAPTERS-8c21e7 (this adapter design). Receipts in SZLHOLDINGS/wave-logs mesh/2026-12-04/ouroboros/lane-c-*/.
- **No deployment witness:** nothing here claims this adapter is deployed, signed, trusted, or executed. Qualification, when it exists, is replay of the complete pinned fixture matrix per profile section 10.

## Adapter scope

Propose-only ledger store adapter preserving insertion-order JSONL, record_sha256, signed bytes, chain fields, and SCITT profile distinctions.

## Non-goals

- No schema.py, jsonl.py, or scitt_profile.py runtime modification.
- No canonicalization that replaces signed bytes or changes insertion-order semantics (3,11).
- No claim that SCITT registration, a ledger append, or a signature proves signer trust (0,5).
- No new digest algorithm, runtime digest re-derivation, or deployment witness (4,11,13).

## Design (proposed)

- Define append_adapter(record,receipt), load_adapter(jsonl_bytes), and verify_adapter(entry,key_mode) without changing existing storage interfaces.
- Store {record_bytes,record_sha256,receipt_ref,chain_fields,scitt_meta}; record_sha256 is SHA-256 of exact stored record bytes (3,4).
- Preserve original JSON member order and signed payload bytes; key order is non-semantic only for storage interpretation, never reserialization (9.4).
- For DSSE entries verify sha256(PAE)==receipt_uid; for readiness entries verify sha256(payload bytes)==payloadSha256 (3).
- Check prev against previous.digest, genesis as 64 zeros, and seq increments by one; reject filtered subsets presented as complete chains (3,12).
- Keep SCITT metadata as an explicit reference, not a replacement for DSSE verification or GovernedAction validation (5,7).
- Use integrity-only, signature-verified, or SKIP exactly; unsigned stored records never become authenticated through ledger custody (5).
- Attach evidence classes to ledger observations; append observed by ledger is MEASURED, external SCITT claims are REPORTED (9.1).
- Record pinned verifier/schema/fixture revisions and executed checks for every qualification claim (10).

## Test plan (proposed conformance vectors)

- Round-trip insertion-order JSONL byte-for-byte and confirm record_sha256 without canonicalizing signed content (3,9.4).
- Test duplicate keys, malformed JSON, integer limits, bad prev, bad seq, reordering, and filtered-subset rejection (3,12).
- Test mixed signed and unsigned entries with PASS, FAIL, and SKIP expectations and no trust upgrade (5,12).
- Test SCITT references remain separable from receipt verification and cannot substitute for a missing payload commitment (5,7).
- Test non-finite floats fail at ingestion and migration while null plus UNAVAILABLE remains representable (9.4).

## Migration note

Existing JSONL and record_sha256 entries remain readable and valid; verification uses original bytes and SHA-256, with SCITT links optional and additive (3,4,9).

## Cross-repo note

All five designs are PROPOSE-ONLY under section 11: owner adjudication is required, no runtime changes or deployment witnesses are claimed, and qualification uses only the complete pinned offline fixture replay (10).
