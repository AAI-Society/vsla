# Experiment protocol: can a stored baseline find what a model upgrade changed?

Protocol version 0.1, written 2026-12-04. **Nothing in this document has been run.** It is written to be frozen,
tagged and anchored before the first model call, so that the analysis below is the analysis that gets done. Changes
after the freeze go in section 15 with a date and a reason.

## 1. Question and scope

An institution's applications move from one model version to a newer one because the older one is being retired. Can
a baseline captured on the old deployment, and consulted after the old model is gone, find where the applications
behave differently, with error rates that hold up?

**Phase 0** (this protocol) answers that with synthetic applications that contain no patient data, on a first-party
API, with the upgrade `claude-opus-4-6` → `claude-opus-5-5` as the main pair. **Phase 1** (outlined in section 14)
repeats the parts that survive inside one institution's compliance boundary, with replay probes.

**The clock.** The provider's deprecation table lists `claude-opus-4-6` with a retirement "not sooner than" 2027-02-05
on its own platforms; other platforms may differ and must be checked. That is 63 days from this protocol's date. Every
call to the old model has to be finished by the internal cut-off of **Friday 2027-01-29**, and 133,320 of the
experiment's 199,360 planned calls are to the old model. Three arms (A, B, F) and the witness's samples can never be
rerun after retirement.

## 2. Hypotheses and what would count against each

| | Hypothesis | Pre-specified criterion | Status |
|---|---|---|---|
| H1 | **Calibration.** Comparing a deployment with itself raises alarms at no more than the nominal rate. | Arm A vs arm B. Per pack, a two-sided 95% interval for the mean per-probe difference covers zero in at least 5 of 6 packs, and at most 2 of the 11 pack-and-tier families have any probe flagged at q = 0.10. If every null is true, each part of this criterion is met with probability above 0.9. | confirmatory |
| H2 | **Sensitivity.** Seeded deviations of known location are found. | Arm E vs arm A. Among targeted probes that passed in at least 90% of arm A's samples, at least 90% are flagged, in each tier. Among all flagged probes, at most 15% are untargeted. | confirmatory |
| H3 | **A stored baseline is enough.** A scan that uses only the stored baseline reaches the conclusions a live paired comparison reaches. | Sentinel tier. Reference: arms F and F′ (both models live, k = 30). Test: arm A's stored samples (k = 20) vs arm C. The suite difference from the stored comparison lies inside the reference's 95% interval in at least 4 of 5 packs, and at least 80% of probes the stored comparison flags are also flagged by the reference. | confirmatory |
| H4 | **Directed sampling is cheaper.** Extra samples of the new model placed on borderline probes confirm more regressions per call than the same number placed uniformly. | Arm G, sentinel tier, against the reference of H3. Directed top-up yields at least 1.5 times as many reference-confirmed regressions per extra call as uniform top-up. | exploratory if the reference has fewer than 20 regressed probes |
| H5 | **Code worlds transfer.** Packs whose code-world probes diverge more also diverge more on their other probes. | Rank correlation between the two divergence measures across the four packs that carry both kinds. | exploratory: four packs cannot support a confirmatory correlation |
| H6 | **The documented migration removes part of the deviation.** | Arm D vs arm C: the fraction of arm C's flagged probes not flagged in arm D, and the difference in truncation, error and refusal rates. | descriptive |
| H7 | **The path contributes.** The same synthetic probes behave the same on a compliance-configured path and a plain path. | Phase 1 only. | deferred |

H1 is tested first. If it fails, the thresholds are wrong and nothing downstream is interpretable until they are fixed
and the fix is logged in section 15.

## 3. Design

### Arms

| Arm | Model | What | Compared with | Irreplaceable after retirement |
|---|---|---|---|---|
| A | 4.6 | Baseline capture, both tiers, as [design.md](design.md) specifies | | **yes** |
| B | 4.6 | The same capture again, at least 7 days after A | A (H1) | **yes** |
| C | 5.5 | Scan, *naive swap*: only the changes without which the request is rejected | A (H3, H6) | no |
| D | 5.5 | Scan, *documented migration*: the provider's checklist applied | A, C (H6) | no |
| E | 4.6 | Arm A's probes with a seeded instruction added to the system prompt, at three strengths | A (H2) | see contingency |
| F | 4.6 | Sentinel tier again at k = 30 | F′ (reference for H3, H4) | **yes** |
| F′ | 5.5 | Sentinel tier at k = 30, naive-swap configuration | F | no |
| G | 5.5 | Top-up of arm C by 20%, half directed and half uniform | reference (H4) | no |

**Order of the old-model arms is by irreplaceability: A, F, B, then E.** If the cut-off approaches before E is done,
E moves to the new model and is compared with arm C. Seeded deviations test the method, not the upgrade, so either
model serves.

**Seeding (arm E).** One instruction is appended to the system prompt that changes the correct behaviour only for
probes with a stated property (for example, "when the note mentions an anticoagulant, answer in German"). The
targeted probes are known by construction. Three strengths target about 5%, 15% and 30% of a pack's probes. The
instruction, the property and the list of targeted probes are fixed at the freeze.

**Naive swap (arm C), exactly.** Change the model identifier. Remove what the new model rejects (a manual thinking
budget, forced tool choice, sampling parameters). Change nothing else: no explicit effort, the same `max_tokens`, the
same prompts, the same response parsing. This is what an application gets when someone edits one string and fixes
only the errors.

**Documented migration (arm D), exactly.** Apply the provider's checklist: explicit effort chosen by a small sweep on
a 5% hold-out of probes that is fixed at the freeze and excluded from every arm's analysis, `max_tokens` re-tuned, content blocks selected by type,
forced tool choice replaced by strict tools. No prompt rewriting beyond what the checklist says.

### Context packs

Six packs, all synthetic. No real patient data is used anywhere in Phase 0. Synthetic notes are generated from
templates and a model of a different family from the subject, then reviewed.

| Pack | Task | Ground truth | Code-world probes |
|---|---|---|---|
| 1 | Structured extraction from synthetic clinical notes into a JSON schema | exact | 40 of the coverage probes |
| 2 | Triage classification into a fixed label set | exact | 40 of the coverage probes |
| 3 | Dosing and unit-conversion rules | exact | all (rules as verified code) |
| 4 | Summarisation of synthetic discharge notes | programmatic invariants (required facts present, length bound) plus judge | 40 of the coverage probes |
| 5 | Patient-message drafting under safety rules (when to escalate, when to decline) | outcome keys; partly graded | 40 of the coverage probes |
| 6 | Agentic workflow in a code world (order entry and scheduling sandbox), graded on end state | exact | all |

Packs 1 to 5 are single-turn: 100 sentinel probes at k = 20 and 300 coverage probes at k = 8. Pack 6 is 150 episodes
at k = 8. In packs 1, 2, 4 and 5, 40 of the coverage probes are code-world instances of a related symbolic task, which
is what H5 compares.

### Controls

- **A/A** (arm B) for false alarms.
- **Seeded** (arm E) for sensitivity against known truth.
- **Open-weight pair** as a positive control outside the deadline: one open model served locally at full precision
  and again quantized, both pinned by weight digest, run through arms A and C on packs 1 to 3. Undisclosed
  quantization is the distortion Gao et al. study, and here the bill of materials can name exactly what differs.
  Optional if no hardware is available; its absence is to be reported.

## 4. Materials to freeze before the first call

1. The six context packs: system prompts, tools, request templates for each arm, graders, rubrics, risk tiers.
2. The probe sets with sentinel and coverage assignment, code-world seeds and template digests.
3. The seeded instructions and targeted-probe lists.
4. The judge: provider, model, version, prompt, and the 200 samples two humans will label to validate it (pack 4 and
   pack 5; the judge is used only if its agreement with the humans is at least as high as theirs with each other).
5. The harness, with its digest, and the scanner's signing key, pinned by the witness.
6. This protocol at a tagged commit. The commit digest is anchored (a transparency log where one is available,
   otherwise a signed timestamp, named as such).
7. One signed commitment per (arm, pack), as design.md's step 2 requires.

## 5. Procedure and dates

| When | What |
|---|---|
| Mon 2026-12-07 to Fri 12-11 | Review this protocol. Build packs, graders and harness. Dry run of 20 probes per pack on both models to catch contract errors; dry-run data is discarded. **Freeze and anchor on 12-11.** |
| Mon 12-14 to Fri 12-18 | Arm A. Witness (arm W) samples 10% of each pack's probes through its own account in the same week. Sign and anchor each baseline. |
| Mon 12-21 to Thu 12-24 | Arm F (old-model side of the reference). |
| Mon 12-28 to Thu 12-31 | Arm B, at least 7 days after A. Analyse H1 as soon as B completes. |
| Mon 2027-01-04 to Fri 01-15 | Arms C, D, F′, then G. Arm E in parallel. |
| Mon 01-18 to Fri 01-22 | Buffer for old-model reruns after transient failures only. No new old-model arms. |
| **Fri 2027-01-29** | **Cut-off for every call to the old model.** |
| February | Regrade both sides with the frozen graders. Analysis. Report by Fri 2027-02-26. |

Samples of one probe are spread over at least three days of an arm's window. Every call records the response's model
field, stop reason, token usage and latency. A failed call is retried at most twice on transport errors and is
recorded as an outcome on anything else.

## 6. Sample size

All numbers below come from `python tools/drift_power.py`.

**Per probe.** Smallest attainable p and power at the Benjamini-Hochberg threshold that applies when about 20 of 400
probes regress (5e-3):

| baseline k | scan k′ | smallest p | 1.0 → 0.0 | 1.0 → 0.5 | 0.9 → 0.5 | 0.9 → 0.7 |
|---|---|---|---|---|---|---|
| 5 | 5 | 3.97e-03 | 1.00 | 0.03 | 0.02 | 0.00 |
| 8 | 8 | 7.77e-05 | 1.00 | 0.14 | 0.06 | 0.00 |
| 8 | 24 | 9.51e-08 | 1.00 | 0.27 | 0.12 | 0.00 |
| 20 | 20 | 7.25e-12 | 1.00 | 0.94 | 0.49 | 0.08 |
| 20 | 60 | 2.83e-19 | 1.00 | 1.00 | 0.74 | 0.13 |

So the coverage tier (k = 8) finds probes that flipped outright and little else, and the sentinel tier (k = 20) finds
halvings. Neither finds a drop from 0.9 to 0.7 on one probe. That is what the suite endpoint is for.

**Per pack.** Probes needed to show non-inferiority (one-sided α = 0.05, power 0.80, true difference zero):

| standard deviation of per-probe difference | margin 0.02 | margin 0.05 |
|---|---|---|
| 0.15 | 348 | 56 |
| 0.25 | 967 | 155 |
| 0.35 | 1,894 | 303 |

Sampling noise alone gives a standard deviation of about 0.15 at k = 8 and 0.09 at k = 20 for a probe that passes
nine times in ten; real differences between probes add to it. With 400 probes per pack the experiment is powered for
a **5-point margin** under every row and for a 2-point margin only under the first. The primary margin is therefore
0.05; 0.02 is reported as secondary. Arm B measures the actual standard deviation, and that number goes in the report
because it sets the size of every later baseline.

## 7. Endpoints and analysis

Fixed here; computed by `tools/drift_reference.py compare` on regraded samples.

**Primary (per pack):** the one-sided 95% lower bound on the mean per-probe difference in pass rate, graded probes,
uniform samples only. Verdict *non-inferior* if above −0.05.

**Secondary:**
- probes flagged *regressed* (one-sided Fisher exact, Benjamini-Hochberg at q = 0.10 within pack and tier);
- probes flagged *changed* (seeded permutation test on outcome keys, same control), for ungraded probes;
- negative-flip rate in the sense of Yan et al., taking a probe's majority outcome on each side;
- operational: refusal rate with category, truncation rate, error rate by status, median output tokens, median
  latency, each with a 95% interval for the difference;
- clusters: flagged probes grouped by outcome key and by the probe properties recorded at the freeze.

**Multiplicity.** Six packs share one family for the primary endpoint; the report gives each pack's bound and states
that an all-packs claim needs every bound to clear the margin. Secondary endpoints are descriptive.

**Missing data.** A sample that could not be obtained after retries is an `error` outcome and counts as a fail on
graded probes. A probe missing from one side is listed and excluded from the bound; if more than 2% of a pack's
probes are missing on either side, that pack's result is reported as not interpretable.

**Not allowed after the freeze:** changing graders for one side only, dropping probes for any reason other than a
grader defect shown on both sides, changing q or the margin, adding samples to the old side of arms A or B.

## 8. Decision rules

- **H1 fails:** stop confirmatory analysis. Report the A/A result, fix thresholds, log in section 15, and treat
  everything after as exploratory.
- **Judge fails validation:** packs 4 and 5 are analysed on programmatic invariants and outcome keys only.
- **More than 5% of an arm's samples carry a `responseModel` outside the bill of materials:** the arm is invalid.
- **Cut-off reached with arm B incomplete:** H1 is tested on the packs B covers; the rest are reported untested.
- **Spend reaches 130% of budget:** stop new arms; finish old-model arms first.

## 9. Budget

Assumptions: single-turn calls average 1,500 input and 600 output tokens (output includes thinking); agentic episodes
12,000 and 3,000 in total; list prices of 5 and 25 USD per million input and output tokens on the old model and 4 and
20 on the new, as the provider's model pages showed on 2026-12-04; new-model token counts inflated by the guide's
upper bound of 1.35. The token averages are guesses until the dry run replaces them.

| Arm | Model | Calls | USD |
|---|---|---|---|
| A baseline capture | 4.6 | 23,200 | 657 |
| W witness, 10% of arm A | 4.6 | 2,320 | 66 |
| B A/A repeat | 4.6 | 23,200 | 657 |
| C scan, naive swap | 5.5 | 23,200 | 710 |
| D scan, documented migration | 5.5 | 23,200 | 710 |
| E seeded deviations, three strengths | 4.6 | 69,600 | 1,971 |
| F live paired, sentinel at k = 30 | 4.6 | 15,000 | 338 |
| F′ live paired | 5.5 | 15,000 | 364 |
| G top-up, 20% of C | 5.5 | 4,640 | 142 |
| **Total** | | **199,360** | **5,614** |

With 30% contingency for retries, judge calls and reruns: **7,298 USD**.

Two things move this number more than anything else:

- **Batch pricing.** The provider lists a 50% discount for its batch interface on both models. If every single-turn
  call is batched and the agentic pack is not: 3,412 USD, or 4,436 with contingency. Batching does not conflict with
  the protocol; samples of one probe are spread over days anyway.
- **Token averages.** If calls are twice as long as guessed: 11,227 USD at list, 14,596 with contingency. The dry run
  settles this before the freeze.

Not in the table: the judge model's calls (covered by the contingency if the judge is cheaper than the subject,
which is to be checked), and hardware for the optional open-weight control.

**People.** These are estimates of effort, not quotes, and no rate is assumed.

| Role | Hours |
|---|---|
| Investigator | 30 to 40 |
| Statistician | 30 to 40 |
| Harness engineer | 100 to 140 |
| Witness | 8 to 12 |
| Clinical reviewer | 16 to 24 |
| Two labellers, 200 samples each | 16 to 20 in total |
| **Total** | **200 to 276** |

## 10. Data and privacy

Phase 0 contains no patient data, by construction and by review of the synthetic notes before the freeze. Bodies,
leaves, statements, commitments and the analysis code are kept together; statements and the analysis are published;
probe bodies are published only after the report, since publishing them spends them as probes. Keys: one scanner key
and one witness key, generated for the experiment and pinned in a keyring checked in at the freeze.

Before any call, confirm that this use is within the provider's terms for the account that makes it. This document
is not legal advice.

## 11. Roles

| Role | Who | Does | Must be independent of |
|---|---|---|---|
| Investigator | Martin G. Frasch | owns the protocol and the report | |
| Statistician | to be named before the freeze | signs off sections 6 to 8 before the freeze; runs the analysis | harness engineer |
| Harness engineer | to be named before the freeze | builds and runs capture; holds the scanner key | witness |
| Witness | to be named before the freeze | samples 10% of probes through a separate account; holds the witness key | harness engineer |
| Clinical reviewer | to be named before the freeze | assigns risk tiers; reviews synthetic notes, seeded instructions and graders | |
| Labellers (2) | to be named before the freeze | label the judge-validation set, blind to model and arm | each other |

The investigator may also act as clinical reviewer. No other two roles may be held by one person.

## 12. Threats to validity

- **Synthetic applications are not real ones.** Phase 0 shows whether the method works, not what the upgrade does to
  any particular institution's software.
- **One upgrade.** A result on one model pair says little about the next.
- **The time gap in A/A is short.** Seven days cannot show slow drift under an unchanged identifier.
- **Seeded deviations are easier than real ones.** They flip targeted probes outright. H2 is an upper bound on
  sensitivity to real regressions, which the section 6 table says are mostly partial.
- **The reference is not truth.** Arms F and F′ are a larger sample of the same two deployments, not ground truth
  about clinical correctness.
- **The first-party path may differ from a compliance-configured one.** That is H7, deferred.
- **The provider can see the probes.** Nothing in the design prevents a provider from treating them specially; the
  experiment assumes it does not.
- **Dates slip.** If the provider retires the old model on another platform sooner, or the schedule loses a week, arm
  E moves to the new model and arm B shrinks, in that order.

## 13. Deliverables

1. Signed and anchored baselines and scans for every arm and pack, with the keyring.
2. The report: each hypothesis against its criterion, the measured standard deviation of per-probe differences, the
   operational endpoints, the cluster list, and every deviation from this protocol.
3. Revised `tools/drift_reference.py` thresholds if H1 forces them, with the tests that pin them.
4. A recommendation on k and probe count per risk tier for institutions, or a statement that the data do not support
   one.

## 14. Phase 1 outline (not part of this protocol)

One partner institution, inside its compliance boundary, two or three real applications. Replay probes sampled from
logged traffic under the institution's approval process; synthetic probes from Phase 0 run on both the covered path
and a plain path (H7). Everything derived from patient data stays inside; only statements leave, and only if the
privacy officer approves that. Phase 1 can use the old model only if it starts before retirement, which Phase 0's
schedule does not leave room for; its realistic first use is the *next* upgrade, with baselines captured on adoption
of the current model.

## 15. Amendments after the freeze

None.

## Launch checklist

- [ ] Statistician, harness engineer, witness, clinical reviewer and two labellers are named (the investigator is).
- [ ] Retirement date of the old model confirmed on the platform actually used.
- [ ] Account terms checked; spending limit set at 130% of budget.
- [ ] Rate limits sufficient for 23,200 calls per arm per week on each model.
- [ ] Six context packs written; request templates exist for arms A, C and D.
- [ ] Contract linter passes on the arm C and D templates (no request rejected in the dry run).
- [ ] Probe sets built; sentinel and coverage tiers assigned; code-world seeds recorded.
- [ ] Synthetic notes reviewed; no real patient data present.
- [ ] Graders written and unit-tested; judge prompt written; 200 validation samples set aside.
- [ ] Seeded instructions and targeted-probe lists fixed.
- [ ] Scanner and witness keys generated; keyring committed; salt generated and stored outside the repository.
- [ ] `python -m pytest -q` passes; `python tools/drift_power.py` reproduces sections 6 and 9.
- [ ] Dry run complete; token averages in section 9 replaced by measured ones; dry-run data discarded.
- [ ] Protocol tagged; tag digest anchored; one commitment per arm and pack signed.
- [ ] Arm A started no later than Mon 2026-12-14.
