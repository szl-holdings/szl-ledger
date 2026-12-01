# LEADERS-STUDY: szl-ledger (tranche 7a, 2026-12-01)

Status: PROPOSE-ONLY research card. This file is a study proposal, not an approved plan and not an implementation. Nothing here authorizes any change to this repository. Merge or close is an owner decision. Scope: public-surface study (GitHub + published standards). Detection rule: every technique carries a source + an applicability test. Unverifiable claims are marked unverified and are not adopted.

## Repository under study (measured 2026-12-01)

szl-ledger v0.1.0 scaffold: deterministic JSONL ledger (szl.ledger/v1), SHA-256 hash chain, fail-closed CLI. REGISTER-AS-YOU-RELEASE doctrine: nothing published yet. Docs contained estate-audit.json only; no study of any name existed at qualification time (fresh docs listing 2026-12-01).

## Domain leaders (ledger / receipt integrity)

L1. IETF RATS Attested Inference Receipt (AIR), COSE/CWT profile (drafts -00 to -02). Source: https://datatracker.ietf.org/doc/html/draft-tsyrulnikov-rats-attested-inference-receipt/ . Absorb candidate: align a future ledger row envelope to an AIR-shaped COSE/CWT profile without weakening the fail-closed verifier. Test: every unmapped field fails closed.
L2. Certificate Transparency append-only log semantics (RFC 6962, RFC 9162). Source: https://datatracker.ietf.org/doc/html/rfc6962 . Absorb candidate: inclusion proofs and chain-head consistency checks for szl.ledger/v1. Test: leaf-hash determinism; a tampered chain must fail a consistency check.
L3. DSSE PAE byte-stability doctrine (in-toto / Secure Systems Lab). Source: https://github.com/secure-systems-lab/dsse/blob/master/protocol.md . Absorb candidate: freeze canonical byte vectors before any signing is added. Test: byte-identical re-serialization of every row.
L4. Sigstore cosign bundles + Rekor transparency entries (watch, ecosystem alignment). Source: https://github.com/sigstore/rekor . Absorb candidate: later binding of ledger heads to a transparency log. Operational fit for an offline-first tool UNVERIFIED; watch only.

## UNAPPROVED absorb candidates (none approved by this card)

A1. Negative conformance vectors for tampered-chain classes (dropped row, reordered rows, hash rewrite). A2. Inclusion-proof API sketch in docs. A3. Chain-head notarization hook (owner-gated: any external store is private-Hub owner terrain). A4. Consistency-proof guarantees added to the REGISTER-AS-YOU-RELEASE release checklist.

## Honest gaps

No adversarial audit exists. Admin resistance UNVERIFIED. The CLI is scaffold-grade and unpublished; zero releases, zero users, no benchmarks. Energy/carbon: UNAVAILABLE (not measured). This study is UNSIGNED and is not an authorization artifact, not Khipu, not a merge approval. Observations are same-day and can drift; re-verify before any use.

## Doctrine preserves

Fail-closed stays the default. Deterministic serialization is a correctness property, never a performance claim. No speed-as-correctness. MEASURED-only claims. Research pilot only; this card creates no obligation and no deadline.
