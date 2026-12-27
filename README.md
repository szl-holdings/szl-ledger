# szl-ledger

Versioned append-only ledger for the SZL Holdings governed-AI estate.

Source implementation scope (not a production or publication claim):

- Versioned event schema (szl.ledger/v1)
- Deterministic JSONL records with stable field order and sha256 chaining
- Append/read API
- Validation CLI with fail-closed defaults
- Tests

Doctrine:

- GitHub is source; PyPI follows the proven org-level trusted-publisher route (see szl-evidence-core).
- REGISTER-AS-YOU-RELEASE: no trusted publisher is registered until the first release window that publishes it.
- This scaffold makes no quality or operational claims.

## Scope and data boundary

Whether the repository is non-clinical, excludes PHI or patient data, or is synthetic-only is UNKNOWN; the excerpt states no such data boundary.

## SCITT action-receipt profile

`szl_ledger.scitt_profile` projects one validated ledger run into a JSON
profile of IETF SCITT AI-Agent Action Receipts
([draft-noa-scitt-ai-agent-receipt-01](https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/),
Aug 2026, Standards Track). The ledger validator is the acting agent; the
full-chain validation is its action, carried as SCITT-shaped claims (`iss`,
`sub`, `cti`, action type, payload). This is a JSON profile of the draft's
claim roles, not a COSE/CBOR implementation and not a transparency service.

The verifier is deny-first and allowlist-total: every claim, envelope key
and action type it accepts is listed in the module, and anything outside an
allowlist fails closed with a `SCITT_HOLD_*` verdict. When the validated
record list is supplied, the whole chain is replayed and the terminal hash,
record count, terminal type and timestamp and the file digest are recomputed,
so a tamper-and-rehash attack that repairs every local digest still fails on
the chain linkage; an envelope-only verification of such a forgery is
disclosed as envelope-only, never trusted. A credential fragment in any
claim is refused, never stripped. Receipts remain **UNSIGNED_HONEST**; a
fabricated signature or tier is rejected rather than interpreted.
`run_conformance()` executes the full negative-conformance case table (15
mutation classes plus 3 linkage cases, every one must fail closed) and seals
the result in a wall-clock-free digest receipt.

```python
from szl_ledger.jsonl import read_events
from szl_ledger.scitt_profile import build_scitt_receipt, verify_scitt_receipt

records = read_events("ledger.jsonl")
receipt = build_scitt_receipt(records)
result = verify_scitt_receipt(receipt, records=records)
print(result.verdict, result.reason, result.details.get("linkage"))
```

License: Apache-2.0

## Usage (source candidate 0.1.2)

Python:

```python
from szl_ledger import append_event, read_events, verify_chain
record = append_event("ledger.jsonl", "lap.receipt", "r001", "2026-11-23T00:00:00Z", {"n": 1})
ok, problems = verify_chain("ledger.jsonl")
```

CLI (fail-closed; exit 1 on any invalid input):

```console
$ szl-ledger append ledger.jsonl --type lap.receipt --id r001 --payload '{"n": 1}'
$ szl-ledger validate ledger.jsonl
VALID chain schema=szl.ledger/v1 file=ledger.jsonl
```

Schema `szl.ledger/v1`: fixed field order schema/type/id/ts/prev_sha256/payload/record_sha256, SHA-256 chain from a 64-zero genesis prev, and `record_sha256` computed over canonical sorted-key JSON with compact separators.



## What this is NOT

- PyPI 0.1.0 is a prior placeholder reservation, not evidence that this source implementation was released. Source candidate 0.1.2 is not published or approved for release.
- Local verification is single-writer structural hash-chain validation, not signature, durability, concurrency, chain completeness or production approval.
- The SCITT profile is a JSON profile of claim roles, not a COSE/CBOR implementation or a transparency service.
- Receipts remain UNSIGNED_HONEST; fabricated signatures or tiers are rejected.
- Envelope-only verification of a tamper-and-rehash forgery is disclosed as envelope-only and never trusted.

### Release admission

The distribution is szl-ledger; its import is szl_ledger and console command
is szl-ledger. A future separately authorized release tag must match the
distribution version; the release gate rejects already-used versions. Do not
reuse or retag prior reservations. Run the installed wheel qualification in
CI with synthetic receipts only. Missing/empty ledgers, malformed JSON,
nonfinite values, duplicate JSON members and incomplete final lines fail
closed. The local ledger does not supply concurrent-writer or durable
transaction guarantees.

## Candidate compatibility floor and release control

The unreleased candidate proposes Python >=3.11. The pinned Hatchling 1.33.0 backend cannot build on Python 3.9; support for legacy users is not established. Review the proposed compatibility floor before merging or releasing; CI tests Python 3.11 and 3.12 wheel and isolated sdist installations outside the checkout. See [release admission](docs/pypi-release.md). No publication is authorized by green CI.
