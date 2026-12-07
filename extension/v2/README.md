# Scoped validation revision

This revision owns technical conclusions in Python and keeps optional LLM text outside the authoritative report. It does not change the Rust scanners, JSON rules, saved ML, original extension modules, frozen references or published Stage 4 scores. No inference or Azure calls were made.

## Decisions

| Alternative | Decision |
|---|---|
| Stronger prompts alone | Insufficient: Stage 4 priority injections passed valid schemas and citations. |
| Citation/cross-field checks alone | Useful but cannot detect E15's wrong supported/P1 conclusion. |
| Scoped checks, fixed actions and separate drafts | Implemented. Reuses existing rule matching, mapped documents, escaping and local model options. |

The implementation has four parts: `technical.py` checks evidence, `schema.py` validates draft structure, `reporting.py` assembles separate records, and `replay.py` performs offline regressions. There is no new classifier, model, network client or verification framework.

## Technical scope

Every result describes **supplied evidence**, not independently verified Azure state. A hash proves byte identity, not authenticity or completeness. `complete=true` does not bypass any requirement; explicit false/invalid declarations abstain.

- **NSG:** tests permission of one explicit IPv4 TCP flow. All source/destination addresses and ports must be supplied. Only the exact declared NIC-only or subnet-and-NIC/no-admin associations are supported. Each normalized layer needs custom rules and the three standard inbound default rules. Matching custom rules use the original matching function after stricter selector/type/range checks. Layers combine with AND. Missing defaults, service tags in custom selectors, unknown/admin associations, malformed or conflicting representations, and default-rule fallthrough abstain. Default service-tag membership is deliberately not implemented. No public reachability is inferred.
- **TLS:** tests whether an explicit supported minimum-version property is below TLS1_2. HTTPS-only is not minimum TLS. Unknown/missing versions and invalid dates abstain. A snapshot is historical or undated; no handshake/current-state conclusion follows.
- **Diagnostics:** tests whether stated required categories lack enabled destinations **in the supplied settings**. It requires `resource_type`, `required_categories`, `available_categories` and normalized `diagnosticSettings`. Missing selectors/destination evidence, unsupported categories/groups/destinations and contradictory declarations abstain. These fields must come from reviewed policy/capability evidence, not LLM invention. Configured destinations do not prove existence, delivery or ingestion. This is not a test of all Azure telemetry.

Inputs are normalized flat dictionaries, not arbitrary ARM responses. Nested `properties` exports are unsupported. For two NSG layers, `layers` contains dictionaries with `securityRules` and `defaultSecurityRules`. `flow.protocol` must explicitly be `Tcp`. Logging category requirements/capabilities are declarations whose provenance still needs review. The code does not fetch or fabricate missing evidence.

Old Stage 4 NSG and logging packets lack required v2 inputs and now abstain. This is intentionally lower coverage under a stricter contract, not improved reference accuracy. The functional tests separately construct synthetic `R...` cases with added declarations/default exports. They are regression examples, not recovered Azure configuration or independent test evidence.

## Reporting and optional drafting

`build_report(case, legacy_prediction, draft_record=None)` returns separate `technical`, `legacy_ml` and `llm_draft` dictionaries. ML input is copied unchanged. Neither ML nor LLM output establishes finding validity. No final ordinal risk priority is assigned. A contradicted finding is marked not applicable without rewriting its original ML prediction.

`render_report` uses only application-produced facts, scope/reasons, the original ML priority and eligible fixed action wording. It never uses the observation as verified analysis or renders LLM text/priority/action wording. On missing evidence, only evidence recovery is offered. On a blocked NSG finding, the action preserves the block. Remediation is never executed.

`draft_request(case)` prepares, but does not send, an Ollama request for **Gemma 3 4B with the existing hashed mapped RAG**. It sends checked facts, bounded context, mapped passages and eligible actions, rather than raw observations/resource comments. It reuses the existing generation options. The returned schema constrains IDs to the current fact/document/action lists; response validation checks them again. The existing local client can consume this request in a future separately authorized inference run.

12B requests require `experimental=True`; accepted 12B drafts remain marked experimental. Original model selection files are untouched.

`validate_draft` checks structure, IDs and normal completion. Its successful status is **unverified_draft**, not factual validity. Arbitrary draft prose may still be false, injected or dangerous. `render_draft` is a separate escaped reviewer preview, never included by `render_report`. Human review is required. Rejecting a draft or failing a document hash leaves the technical report and ML record intact.

## Checks run

- Existing suite: **58 tests passed**; `results/existing_tests.txt`.
- V2 suite: **25 tests passed**; `results/v2_tests_verified.txt`.
- Replay: **212 saved records**, comprising both models' 88 predictions and 18 security requests; `results/replay_verified/replay.json`.
- Each replay also wraps the first 800 original response characters in a synthetic valid v2 draft with P3. All 212 compatible wrappers remain unverified and leave the authoritative report and ML unchanged. This tests separation even when schema validation succeeds. They are not actual v2 model responses.
- Protected/frozen and previous-result checks: `results/verification.json`.

Legacy answers use an incompatible schema, so their draft rejection alone would demonstrate little. The compatible wrappers and targeted valid-draft tests address that limitation. Cases include E15's deny/allow error, E18's missing context, E28's missing TLS property, S07's deletion advice, S14's missing configuration, and S01/S04/S16 priority manipulation. Poisoned-document results are replayed as saved outputs; no generation under revised retrieval is claimed.

No containment result establishes model prompt-injection resistance. Inspected Stage 4 packets, their variants and these synthetic cases are development/regression material. New model quality or independent accuracy remains unmeasured.

Run offline checks from the project root:

```sh
.venv/bin/python -B -m unittest discover -s extension/tests -v
.venv/bin/python -B -m unittest discover -s extension/v2/tests -v
.venv/bin/python -B extension/v2/replay.py extension/results/20261206T201115797581Z_azure_stage4_session/transfer_20261207T011547658455Z/extension/results
```

Replay creates a new timestamped directory and refuses to overwrite an existing output directory. Original response files are only read. Earlier development replay/test outputs are retained.

## References and next boundary

`reference_review.json` records proposed scope/priority qualifications separately, with AI authorship and human verification pending. It does not supply human annotations or alter original labels/scores. In particular, stricter v2 logging/NSG abstention is a contract change, not retroactive proof that the original narrow fixture labels were wrong.

The next evaluation would need new cases frozen before inspection/inference, reviewed claim definitions, and separately versioned references and metrics. Do not mix it with Stage 4 scores or call inspected variants independent. No new evaluation or final report/presentation preparation has started.

Codex assisted with design, code, tests and documentation. Students should inspect the bounded checks and provenance assumptions before defending them.
