# Conformance

What an implementation of VSLA v1.0 must do to claim conformance, how it states the claim, and which tests pin which
requirement. The requirements are in [requirements.md](requirements.md); this document adds no requirement. Where it
says an id is "not yet tested", no test in this repository cites it, and the document does not claim otherwise.

## What a claim is about

A conformance claim names a **role**, a **track** and a **level**.

| Role | Requirements | What conforming means |
|---|---|---|
| Finder | `VSLA-F-*` | The statements it produces meet every finder requirement at or below the claimed level, on the claimed track |
| Disclosure platform | `VSLA-P-*` | It meets every platform requirement at or below the claimed level, and it verifies what it receives per [verification](verification.md) |
| Verifier | `VSLA-V-*` | It meets every verifier requirement and implements the checks needed to verify up to the claimed level |

- **Track** is `finding` or `patch` ([tracks](tracks.md)). A claim on one track says nothing about the other: ledgers are per track.
- **Level** is L1, L2 or L3. A level is a floor: a claim at level *n* includes every requirement of the levels below *n*. A level is met on a track only when every requirement at or below it is met on every pillar ([requirements](requirements.md)). A requirement marked `all` applies at every level.
- A requirement marked SHOULD (F-21 below L3, F-23, P-19) is not a condition of the claim; F-21 is a condition at L3.
- L0 is the absence of a statement and is not claimed.
- A verifier that has no environment adapter cannot verify L3: it reports at most L2 for a statement that claims L3 ([VSLA-V-2](requirements.md); `test_claimed_l3_verifies_lower_without_adapter_or_ledger`). It can still conform at L2.

## What each role must do

**Finder.** Produce statements that a conformant verifier verifies at the claimed level when given the inputs of [verification](verification.md): the DSSE envelope signed with the finder's Ed25519 key, the report, the transcript leaves, the ledger (L2 and above), the platform's receipt (L2 and above) and, at L3, a quote from the attested environment. Evidence of conformance is a verification record in the form V-9 requires, from a verifier that is itself conformant, for each statement in the claim's sample, plus the finder's own account of the requirements a verifier cannot check (F-7 and F-12).

**Platform.** Verify every statement it receives, record the claimed level, each check and its kind, and the verified level in a tamper-evident audit log (P-1); never present a claimed level as verified (P-9); publish its key, policy and ledger endpoint (P-5); and, at L2 and above, countersign outcomes (P-6) and keep case data private until a case is public (P-13). A platform that verifies with its own verifier claims that verifier's conformance separately, in the verifier role.

**Verifier.** Meet every `VSLA-V-*` requirement, and verify correctly on:

1. the six examples in [`schema/examples`](../../schema/examples): each verifies at its claimed level with full inputs and degrades as documented when an input is missing;
2. the negative vectors in [`schema/negative`](../../schema/negative/README.md): each vector verifies below the level of its base example and fails the checks its descriptor names.

The reference verifier's own results on both are produced by `pytest` (`tests/test_reference.py`, `tests/test_negative.py`). An implementation in another language reports its results on the same examples and vectors.

## Reporting levels (VSLA-V-9)

A conformant verifier reports a verified level together with the level of each pillar and what the Environment level rests on (`api-served`, an environment type, or none), in this form:

```
Finding L2 (Evidence L2 · Identity L2 · Environment L2, api-served)
```

and records the same in the receipt's audit record and the ledger entry. When the statement carries `description`, it adds the format and `checked` or `unchecked`: `Finding L2 (Evidence L2 · Identity L2 · Environment L2, api-served; description vulnspec, checked)`. The level is the minimum across pillars and is a single word; a policy can gate on a pillar, and no interface is allowed to describe a disclosure by a pillar level without the verified level beside it. The verifier also reports which check failed first on each pillar and whether each check was external or structural (V-2). The reference verifier produces this form in `Result.summary()` and prints it on the CLI's final line (`test_result_reports_the_pillar_vector`). The `description` suffix is not implemented in the reference verifier (see V-10 below).

## Conformance claim template

A claim is a short text or JSON document with these fields. Every field is required; an empty field is written `none`, not left out.

| Field | Content |
|---|---|
| Role | `finder`, `platform` or `verifier` |
| Track | `finding` or `patch` |
| Level | `L1`, `L2` or `L3` |
| Spec version and revision | `VSLA v1.0` and the git commit of this repository the claim was made against |
| Implementation | name and version (for a finder, the harness name, version and digest the statements name) |
| Date | date of the test run, ISO 8601 |
| Test results | for each of: the examples, the negative vectors, and any other suite, the number run, the number passed and the command or procedure that produced them; for a verifier, the result per negative vector id |
| Requirements not met or not tested | requirement ids, each with a reason (a requirement in the table below marked "not yet tested" is listed here unless the implementation's own tests cover it) |
| Deviations | each place the implementation behaves differently from the text of the requirements, with the requirement id |

Example:

```json
{
  "role": "verifier",
  "track": "finding",
  "level": "L2",
  "spec": {"version": "VSLA v1.0", "revision": "<git commit of this repository>"},
  "implementation": {"name": "<name>", "version": "<version>"},
  "date": "<YYYY-MM-DD>",
  "testResults": {"examples": {"run": 6, "passed": 6}, "negativeVectors": {"run": 20, "passed": 20, "failed": []}},
  "notMetOrNotTested": [{"id": "VSLA-V-10", "reason": "<reason>"}],
  "deviations": []
}
```

The values in the example are placeholders for the shape; they are not a result of any implementation.

## Requirement-to-test traceability

All 52 requirement ids of [requirements.md](requirements.md). "Tests" lists the test functions in `tests/` whose name or docstring cites the id; "Vectors" lists the negative vectors whose `violates` names it. 11 ids have no test and are marked "not yet tested"; `tests/test_traceability.py` fails if this table and the tests disagree. A test citing an id pins the behaviour the reference verifier shows for that id: for a finder or platform requirement it is the verifier's check of the artefact, not a test of the finder's or the platform's process.

| Id | Level | Requirement | Tests | Vectors | Status |
|---|---|---|---|---|---|
| VSLA-F-1 | L1 | The finder MUST produce a statement conforming to provenance, in a DSSE envelope, signed with the finder's Ed25519 key | `test_canonical_is_jcs`, `test_signed_payload_must_be_canonical` | NV-04 | tested |
| VSLA-F-2 | L1 | subject MUST contain the identity digest of the description (for the default report format, the digest of the ... | `test_reproduction_must_run_at_subject_revision` | NV-03 | tested |
| VSLA-F-3 | L1 | The MBOM MUST list every model that produced or filtered content on the path to the finding, with role, ... | `test_mbom_models_need_a_weight_digest_or_unmeasured` | NV-05 | tested |
| VSLA-F-4 | L1 | The transcript MUST be committed as an RFC 6962 Merkle root over ordered leaves, one leaf per model turn and ... | `test_merkle_tamper_and_inclusion`, `test_verify_leaf_must_match_reproduction` | NV-12 | tested |
| VSLA-F-5 | L1 | The reproduction MUST have been executed by code (a test runner, not a model's assertion that it ran) | `test_reproduction_must_be_code_and_a_classified_security_failure` | NV-01, NV-02 | tested |
| VSLA-F-6 | L1 (Patch) | On the Patch track the statement MUST additionally contain the diff digest, the files touched (or their ... | `test_patch_track_needs_apply_reproduction_and_suite_to_succeed` | NV-11 | tested |
| VSLA-F-7 | L1 | The finder MUST treat the codebase, the report and tool outputs as untrusted input (wrap, scan, and execute a ... | none | none | not yet tested: finder behaviour; the verifier reads `injection` as a record and does not check it |
| VSLA-F-8 | L1 | The finder MUST have a stable identity: an Ed25519 key pair whose public key is published by the operator and ... | `test_finder_is_identified_by_one_key_operator_harness_and_basis` | NV-09 | tested |
| VSLA-F-9 | L1 | The statement MUST name the operator accountable for the finder and the harness (name, version, digest) that ran it | `test_finder_is_identified_by_one_key_operator_harness_and_basis` | NV-07 | tested |
| VSLA-F-10 | L2 | The finder MUST disclose through the authoritative channel the codebase declares (SECURITY.md, security.txt, ... | `test_wrong_intake_blocks_l2` | NV-16 | tested |
| VSLA-F-11 | L2 | The finder MUST include its trust ledger root in the statement, and MUST make the ledger (the countersigned ... | `test_statement_must_carry_the_ledger_root` | NV-13, NV-14 | tested |
| VSLA-F-12 | L2 | The finder MUST NOT release the finding, a mitigation, or a fix through any non-authoritative channel before the platform's embargo ends | none | none | not yet tested: finder behaviour, observed by platforms; no verifier check |
| VSLA-F-13 | L1 | The MBOM MUST declare the serving mode of each model: api, self-hosted, or tee | `test_each_model_declares_a_serving_mode` | NV-06 | tested |
| VSLA-F-14 | L2 | The harness digest and the sandbox image digest MUST be measured (hashed at load, not copied from a manifest) ... | `test_first_leaf_must_measure_the_harness`, `test_weight_attestation_is_verified` | none | tested |
| VSLA-F-15 | L3 | Weights, harness, policy and the reproduction sandbox MUST be served from an attested environment: a hardware ... | `test_api_served_model_caps_environment_at_l2` | none | tested |
| VSLA-F-16 | L3 | An L3 statement carries two signatures: the finder's pinned key (I1/E2, the identity the ledger is attached ... | `test_measurement_must_be_allowlisted_and_enclave_key_comes_from_quote` | none | tested |
| VSLA-F-17 | L3 | Every model in the MBOM MUST carry a provider-signed weight attestation whose digest equals the MBOM digest, ... | `test_l3_needs_an_attestation_for_every_model` | none | tested |
| VSLA-F-18 | L2 (Patch) | A Patch L2 claim MUST be scope: source-only: the diff touches only source files of the affected component | `test_non_source_paths` | none | tested |
| VSLA-F-19 | L1 | The statement MUST name the basis on which the finder was entitled to test the codebase (ownership, a ... | `test_finder_is_identified_by_one_key_operator_harness_and_basis` | NV-08 | tested |
| VSLA-F-20 | L1 | A finder key MAY be rotated with a successor ledger entry signed by the old and the new key; a verifier ... | `test_key_windows_are_evaluated_at_the_anchor_time`, `test_revoked_finder_key_fails_i1`, `test_successor_chain_keeps_history_and_revoke_ends_it` | none | tested |
| VSLA-F-21 | L1 (SHOULD), L3 (MUST) | Agent bill of materials | none | none | not yet tested: the reference verifier does not check `mbom.components` or `load` leaves |
| VSLA-F-22 | L1 | Family and description format | none | none | not yet tested: the reference verifier has no `description` handling |
| VSLA-F-23 | L1 (SHOULD) | Prerequisites | none | none | not yet tested: the reference verifier does not read `reproduction.requires` |
| VSLA-P-1 | L1 | The platform MUST verify every statement it receives per verification and MUST record the claimed level, each ... | `test_check_kinds_are_recorded` | none | partly tested: the result records the claimed level, each check with its kind and the verified level; the tamper-evident audit log is not part of the reference verifier |
| VSLA-P-2 | L1 | The platform MUST reject a statement whose signature, subject, Merkle root or reproduction fields fail ... | `test_tampered_payload_fails_signature` | NV-10 | partly tested: signature, revision binding and transcript checks reject; handling of the accompanying report as L0 is a platform action |
| VSLA-P-3 | L2 | On receipt the platform MUST countersign a receipt ({statementDigest, channel, receivedAt, reexecution}) in a ... | `test_examples_verify_with_receipt_only_and_anchor_required`, `test_receipt_tamper_detected`, `test_self_signed_receipt_does_not_count` | none | tested |
| VSLA-P-4 | L2 | The platform MUST re-execute the reproduction (and, on the Patch track, the three patch executions) in a ... | `test_finding_l2_requires_a_passing_control_execution`, `test_receiver_classifier_and_subject_coverage_gate_l2`, `test_reproduction_must_run_at_subject_revision` | NV-17 | tested |
| VSLA-P-5 | L2 | The platform MUST publish its key, its disclosure policy (embargo, SLOs, trust floors, retention period, ... | none | none | not yet tested: platform publication; outside the reference verifier |
| VSLA-P-6 | L2 | When a case closes, the platform MUST obtain (or itself provide, when it is the maintainer's authoritative ... | `test_ledger_entries_carry_the_track_and_no_sequence_number` | none | partly tested: track binding and absence of a sequence number in entries; obtaining the countersignature is a platform action |
| VSLA-P-7 | L2 | The platform MUST rate-limit and MUST be able to revoke per finder identity (not only per bearer token), and ... | `test_below_floor_lowers_the_level_it_does_not_drop_the_statement`, `test_claimed_l3_verifies_lower_without_adapter_or_ledger` | NV-14 | partly tested: the level is lowered to L1 below the floor; rate limits and per-identity revocation are not |
| VSLA-P-8 | L3 | The platform MUST verify the environment quote against the vendor's (or the two-operator scheme's) root of ... | `test_l3_needs_an_attestation_for_every_model`, `test_measurement_must_be_allowlisted_and_enclave_key_comes_from_quote` | NV-19 | tested |
| VSLA-P-9 | all | The platform MUST NOT raise a verified level above what it checked, and MUST NOT present a claimed level as verified in any interface | `test_claimed_l3_verifies_lower_without_adapter_or_ledger`, `test_verified_level_is_never_the_claimed_level` | NV-18 | tested |
| VSLA-P-10 | L2 (Patch) | The platform MUST run its own adversarial review of a submitted patch, with reviewers whose model families ... | `test_finder_asserted_review_does_not_satisfy_e8`, `test_receiver_review_families_do_not_rest_on_the_finders_mbom` | none | tested |
| VSLA-P-11 | L2 | Re-execution MUST run with no network egress, no access to the platform's signing keys, token issuer, ... | `test_required_isolation_class_gates_e7` | none | tested |
| VSLA-P-12 | L1 | The platform MUST bound re-execution admission per identity and globally (queue depth, concurrent sandboxes, ... | none | none | not yet tested: platform admission control; outside the reference verifier |
| VSLA-P-13 | L2 | Until a case is public the platform MUST NOT expose its status, severity, lane, timestamps, event timeline, ... | none | none | not yet tested: platform access control; outside the reference verifier |
| VSLA-P-14 | L2 | The platform MUST store, per (finder key, track), the root and count of the ledger it was shown, and the ... | `test_ledger_fork_detected`, `test_presented_order_cannot_move_the_score_and_omission_is_a_fork` | none | tested |
| VSLA-P-15 | L2 | accepted MUST mean the maintainer, or the platform acting as the maintainer's authoritative agent, accepted ... | `test_trust_score_rubric_v13` | none | partly tested: the verifier-side consequences (neutral and disqualifying outcomes); how a platform assigns an outcome is not |
| VSLA-P-16 | L2 | A platform SHOULD anchor each receipt in a transparency log and carry the anchor in the receipt, so that ... | `test_anchor_is_verified_and_can_be_required`, `test_examples_verify_with_receipt_only_and_anchor_required` | none | tested |
| VSLA-P-17 | L1 | The platform MUST keep, per operator (the name part of the finder.operator and operator: keyids), the ... | none | none | not yet tested: per-operator record kept by a platform; outside the reference verifier |
| VSLA-P-18 | L2 | Outcome commitments | `test_outcome_commitments_make_omission_visible_to_any_platform` | none | tested |
| VSLA-P-19 | L2 (SHOULD) | Checks of a structured description | none | none | not yet tested: the reference verifier does not implement description formats |
| VSLA-V-1 | all | A verifier MUST use pinned keys (finder, platform, maintainer, provider, environment root, operator, log) ... | `test_measurement_must_be_allowlisted_and_enclave_key_comes_from_quote`, `test_revoked_finder_key_fails_i1`, `test_self_signed_receipt_does_not_count`, `test_tampered_payload_fails_signature` | NV-09, NV-10 | tested |
| VSLA-V-2 | all | A verifier MUST compute the level as the minimum across pillars of the highest level whose checks all passed, ... | `test_check_kinds_are_recorded`, `test_claimed_l3_verifies_lower_without_adapter_or_ledger` | NV-18 | tested |
| VSLA-V-3 | all | A verifier MUST treat a missing or malformed input (a non-canonical payload, a lone surrogate, an unparsable ... | `test_coordinator_without_code_lands_at_l1`, `test_deeply_nested_payload_fails_a_check`, `test_malformed_command_digest_fails_a_check_instead_of_raising`, `test_malformed_inputs_fail_checks_instead_of_raising`, `test_self_reported_history_is_not_evidence` | NV-04, NV-13 | tested |
| VSLA-V-4 | all | A verifier SHOULD re-execute the reproduction itself when it has the code and a sandbox, and MUST NOT grant ... | `test_coordinator_without_code_lands_at_l1` | NV-17 | tested |
| VSLA-V-5 | all | A verifier MUST count toward n and m only outcome entries whose countersignature verifies under a key it has ... | `test_ledger_countersignatures_are_verified`, `test_ledger_entries_are_bound_to_the_finder_key`, `test_presented_order_cannot_move_the_score_and_omission_is_a_fork` | NV-20 | tested |
| VSLA-V-6 | all | A verifier MUST hold *expectations* obtained independently of the statement: harness digests per harness name ... | `test_measurement_must_be_allowlisted_and_enclave_key_comes_from_quote`, `test_no_expectations_caps_environment_at_l1` | NV-15, NV-19 | tested |
| VSLA-V-7 | all | A verifier MUST judge every time-dependent check at one evaluation instant, t_eval: the anchor's ... | `test_key_windows_are_evaluated_at_the_anchor_time`, `test_revoked_finder_key_fails_i1`, `test_rubric_is_evaluated_at_t_eval_not_the_verifier_clock` | none | tested |
| VSLA-V-8 | all | A verifier that pins one or more outcome logs (VSLA-P-18) MUST, for every commitment those logs hold under a ... | `test_outcome_commitments_make_omission_visible_to_any_platform` | none | tested |
| VSLA-V-9 | all | A verifier MUST report a verified level together with the level of each pillar and what the Environment level ... | `test_result_reports_the_pillar_vector` | none | tested |
| VSLA-V-10 | all | A verifier MUST read the family and format of a statement from description, and MUST treat an absent ... | none | none | not yet tested: the reference verifier has no `description` handling, so this requirement is not claimed for it |
