# Unplanned HF deletions, 2026-11-25

Companion to `hf-unplanned-deletions-2026-11-25.json`. Factual record only.

- **What:** 35 SZLHOLDINGS model repos deleted 2026-11-25, 22:55:22Z to 22:59:34Z (17:55:22 to 17:59:34 ET).
- **Context:** 14 minutes after the receipted cleanup (`hf-cleanup-2026-11-25.json`, 345 deletes, committed 22:41:28Z). All 35 ids are on that receipt's `kept_ids` list; none is on its `deleted` list.
- **Recorded actor (HF audit log):** account `betterwithage`, write token id prefix `6ab85d79`, source `2600:4040:9a14:a100::/64`, user agent `unknown/None; hf_hub/2.4.0; python/3.12.10`. Same for all 35.
- **Status 2026-12-14:** 17 gone; 18 live again as new repos under the same id (created after the deletion).
- **Restore:** an HF support restore request is being prepared for `hatun-24-doctrine-math-r1-candidate` and `salad-governed-grounded-1p7b-canary`; those ids must not be recreated.

| Repo | Type | Deleted (UTC) | Deleted (ET) | Status 2026-12-14 |
|---|---|---|---|---|
| `SZLHOLDINGS/KILLINCHU-EYE` | model | 2026-11-25T22:55:22Z | 2026-11-25 17:55:22 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/MiniEmbed-Nano` | model | 2026-11-25T22:55:23Z | 2026-11-25 17:55:23 | recreated as a new repo (created 2026-11-26T03:41:40.000Z, public) |
| `SZLHOLDINGS/Moons-Nano` | model | 2026-11-25T22:55:24Z | 2026-11-25 17:55:24 | recreated as a new repo (created 2026-11-26T03:41:41.000Z, public) |
| `SZLHOLDINGS/ReceiptAgent-Nano` | model | 2026-11-25T22:55:24Z | 2026-11-25 17:55:24 | recreated as a new repo (created 2026-11-26T03:41:42.000Z, public) |
| `SZLHOLDINGS/SZL-Khipu-Yachay-Nano` | model | 2026-11-25T22:55:25Z | 2026-11-25 17:55:25 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/TinyKhipu-Nano` | model | 2026-11-25T22:55:26Z | 2026-11-25 17:55:26 | recreated as a new repo (created 2026-11-26T03:41:43.000Z, public) |
| `SZLHOLDINGS/YARQA-ATTN` | model | 2026-11-25T22:55:27Z | 2026-11-25 17:55:27 | recreated as a new repo (created 2026-11-26T03:41:55.000Z, public) |
| `SZLHOLDINGS/chakana` | model | 2026-11-25T22:55:27Z | 2026-11-25 17:55:27 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/frontier-promotion-gate-v1` | model | 2026-11-25T22:55:28Z | 2026-11-25 17:55:28 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/qantu` | model | 2026-11-25T22:55:29Z | 2026-11-25 17:55:29 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/tinku` | model | 2026-11-25T22:55:30Z | 2026-11-25 17:55:30 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/waman` | model | 2026-11-25T22:55:31Z | 2026-11-25 17:55:31 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/szl-blocked` | model | 2026-11-25T22:55:32Z | 2026-11-25 17:55:32 | recreated as a new repo (created 2026-11-26T03:41:59.000Z, public) |
| `SZLHOLDINGS/szl-formulas` | model | 2026-11-25T22:55:32Z | 2026-11-25 17:55:32 | recreated as a new repo (created 2026-11-26T03:42:01.000Z, public) |
| `SZLHOLDINGS/szl-governed-norm` | model | 2026-11-25T22:55:33Z | 2026-11-25 17:55:33 | recreated as a new repo (created 2026-11-26T03:42:02.000Z, public) |
| `SZLHOLDINGS/szl-govsign` | model | 2026-11-25T22:55:34Z | 2026-11-25 17:55:34 | recreated as a new repo (created 2026-11-26T03:42:03.000Z, public) |
| `SZLHOLDINGS/szl-invariants` | model | 2026-11-25T22:55:35Z | 2026-11-25 17:55:35 | recreated as a new repo (created 2026-11-26T03:42:04.000Z, public) |
| `SZLHOLDINGS/szl-kernels` | model | 2026-11-25T22:55:36Z | 2026-11-25 17:55:36 | recreated as a new repo (created 2026-11-26T03:14:49.000Z, public) |
| `SZLHOLDINGS/szl-khipu` | model | 2026-11-25T22:55:37Z | 2026-11-25 17:55:37 | recreated as a new repo (created 2026-11-26T03:42:04.000Z, public) |
| `SZLHOLDINGS/szl-lambda-gate` | model | 2026-11-25T22:55:37Z | 2026-11-25 17:55:37 | recreated as a new repo (created 2026-11-26T03:42:05.000Z, public) |
| `SZLHOLDINGS/szl-nemo` | model | 2026-11-25T22:55:38Z | 2026-11-25 17:55:38 | recreated as a new repo (created 2026-11-26T03:42:06.000Z, public) |
| `SZLHOLDINGS/szl-ouroboros` | model | 2026-11-25T22:55:39Z | 2026-11-25 17:55:39 | recreated as a new repo (created 2026-11-26T03:42:06.000Z, public) |
| `SZLHOLDINGS/szl-provctl` | model | 2026-11-25T22:55:40Z | 2026-11-25 17:55:40 | recreated as a new repo (created 2026-11-26T03:42:07.000Z, public) |
| `SZLHOLDINGS/szl-scratch-r4-upload-validation` | model | 2026-11-25T22:55:41Z | 2026-11-25 17:55:41 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/szl-training-scripts` | model | 2026-11-25T22:55:41Z | 2026-11-25 17:55:41 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/hatun-24-doctrine-math-r1-candidate` | model | 2026-11-25T22:59:27Z | 2026-11-25 17:59:27 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/chakana-r1-candidate` | model | 2026-11-25T22:59:28Z | 2026-11-25 17:59:28 | recreated as a new repo (created 2026-11-26T23:13:49.000Z, private) |
| `SZLHOLDINGS/khipu-structure-v2` | model | 2026-11-25T22:59:28Z | 2026-11-25 17:59:28 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/navigator-candidate_enterprise_20261104` | model | 2026-11-25T22:59:29Z | 2026-11-25 17:59:29 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/receiptagent_v1-candidate_enterprise_20261104` | model | 2026-11-25T22:59:30Z | 2026-11-25 17:59:30 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/receiptagent_v3-candidate_enterprise_20261104` | model | 2026-11-25T22:59:31Z | 2026-11-25 17:59:31 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/szl-triage-qwen3.5-0.8b-lora-study5` | model | 2026-11-25T22:59:32Z | 2026-11-25 17:59:32 | recreated as a new repo (created 2026-11-26T03:42:08.000Z, public) |
| `SZLHOLDINGS/szl-triage-qwen3.5-0.8b-nemo-candidate` | model | 2026-11-25T22:59:32Z | 2026-11-25 17:59:32 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/szl-canary-lora-20261119` | model | 2026-11-25T22:59:33Z | 2026-11-25 17:59:33 | gone (org token 404 on model endpoint) |
| `SZLHOLDINGS/salad-governed-grounded-1p7b-canary` | model | 2026-11-25T22:59:34Z | 2026-11-25 17:59:34 | gone (org token 404 on model endpoint) |

Evidence: the HF org audit-log export and the review's per-repo tables are kept off-repo because they contain full IPs; their sha256 values are in the JSON.
