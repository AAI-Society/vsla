# Design review of the behaviour-drift profile

Reviewed: the design as it stood after four rounds of discussion (use VSLA's primitives for a drift scanner; compare a
model upgrade inside a compliance-configured API; capture baselines by default on adoption; generate probes from
verified code worlds; treat the deployment path as part of the subject). Reviewed against: `spec/v1.0` at revision 4,
`tools/vsla_verify.py`, the provider's migration guide for the upgrade in question, and the literature in the
references. Date: 2026-12-04.

The review found seven problems that would have invalidated an experiment, fourteen that weaken it, and four small
ones. [design.md](design.md) and [experiment-protocol.md](experiment-protocol.md) are the design *after* these
findings; each finding says what changed and what is still open.

**What this review did not do.** It called no model and measured nothing. It read the abstract of the code-world-model
paper, not the paper. It found no documentation either way on whether a HIPAA configuration changes model behaviour,
so the design assumes neither.

## Blocking

### R1. The baseline's sample count caps detection for good

A baseline is captured once and the old model is then retired. The per-probe test's smallest possible p-value is set
by the baseline's k and nothing done later can lower it far enough when k is small.

| baseline k | scan k′ | smallest p | survives BH (q = 0.10, 400 probes) as the only regression |
|---|---|---|---|
| 3 | 3 | 5.0e-02 | no |
| 5 | 5 | 4.0e-03 | no |
| 8 | 8 | 7.8e-05 | yes |
| 20 | 20 | 7.3e-12 | yes |

The earlier design said "several samples per probe". At three or five that would have produced a baseline that can
never flag a single probe, discovered only after the model was gone.
**Change:** k ≥ 8 is the floor for any probe meant to be testable alone; probe sets are split into a sentinel tier
(k = 20) and a coverage tier (k = 8). `tools/drift_power.py` regenerates the table and a test pins the k = 5 failure.

### R2. Partial regressions are invisible per probe at any affordable k

Power of the per-probe test at the threshold that applies when about 20 of 400 probes regress:

| baseline k | scan k′ | 1.0 → 0.5 | 0.9 → 0.5 | 0.9 → 0.7 |
|---|---|---|---|---|
| 8 | 8 | 0.14 | 0.06 | 0.00 |
| 8 | 24 | 0.27 | 0.12 | 0.00 |
| 20 | 20 | 0.94 | 0.49 | 0.08 |
| 20 | 60 | 1.00 | 0.74 | 0.13 |

A probe that passed nine times in ten and now passes seven times in ten will not be flagged. Many such probes add up
to a real loss that the per-probe list never shows.
**Change:** the primary endpoint is the suite-level non-inferiority bound, which pools across probes; the per-probe
list is for finding failure modes, not for deciding whether the upgrade is safe. Flagged probes are clustered and
clusters are tested as units.
**Open:** the margin. At a 2-point margin a pack needs about 350 probes if per-probe differences have a standard
deviation of 0.15, and about 970 at 0.25. Nobody knows that standard deviation yet; the A/A arm measures it.

### R3. Baseline-on-adoption and adaptive sampling pull against each other

The earlier design proposed fitting a predictor of where the models disagree and spending the budget there. A
predictor can only direct samples of a model that can still be called. After retirement the old side is frozen: no
new probes, no extra samples.
**Change:** adaptivity is limited to (a) extra samples of the new model on probes already baselined and (b) live
paired scans during the overlap window. The baseline itself is deliberately broad instead of clever, because the
questions it will be asked are not known when it is captured.

### R4. An upgrade is not a model swap, so "same request, two models" cannot be run

The provider's migration guide for this upgrade lists request-level changes that make the old request invalid or
different on the new model: thinking cannot be disabled and manual budgets return an error; the sampling parameters
`temperature`, `top_p` and `top_k` are to be omitted; the default effort is one level lower; forced tool choice
returns an error; a response can begin with thinking blocks; `max_tokens` bounds thinking plus text; the newer
tokenizer can count the same text as up to about 1.35 times as many tokens; refusals carry more categories. Three
consequences:

1. The comparison is between two *deployments*, each configured as it would really run. "The model changed" and "the
   request changed" cannot be separated by one arm.
2. Variance cannot be reduced by lowering temperature on the new side, so k has to carry it.
3. Two-sample tests on raw completions assume identical decoding on both sides (Gao et al. state this). That does not
   hold here.

**Change:** two scan arms, *naive swap* (only what must change for the request to be accepted) and *documented
migration* (the guide's checklist applied). Tests run on graded outcomes and outcome keys, not strings. A contract
linter runs before any sampling.

### R5. VSLA's rule for L2 evidence cannot be met after retirement

VSLA separates L1 from L2 by the receiver's own re-execution (E7). For a baseline, re-execution means sampling the old
model, which is impossible once it is retired, and impossible at any time for a reader outside the boundary when the
probes are patient data.
**Change:** the witness samples *at baseline time* (D7), which gives the step a deadline nobody can extend. Replay-only
baselines stop at L1 for outside readers, and the design says so. Baselines carry synthetic probes partly so that
something in them can be witnessed.
**Open:** who the witness is. Inside one institution it is a second team with its own credentials, which is weaker
than VSLA's independent platform.

### R6. Storing grades without bodies breaks comparability

If the baseline holds only pass/fail, any later change to a grader or a judge model makes old and new grades
incomparable, and the old samples cannot be regenerated.
**Change:** bodies are kept inside the boundary and both sides are regraded by one grader version at scan time. The
judge is a named model in the bill of materials.
**Open:** this creates a store of prompts and responses with its own retention and access obligations. For replay
probes that store holds patient data.

### R7. Plain digests of clinical text are not safe to publish

VSLA's rule is "digests go in, bodies stay out", with SHA-256. A short clinical string (a lab value, a medication and
dose) has little entropy and its plain digest can be reversed by enumeration.
**Change:** leaf digests are HMAC-SHA-256 under a per-leaf key derived from a per-baseline salt that stays inside the
boundary. One leaf is opened to a third party by revealing its body and its leaf key. Revealing the salt instead
would open every other leaf to enumeration, which an earlier draft of this design got wrong. VSLA's formal analysis
lists the same weakness in the embargoed profile's bare digests.
**Open:** whether even a salted digest derived from patient data may leave the boundary is a privacy officer's
decision. The default in the protocol is that only the statement leaves; per-leaf digests do not.

## Major

**R8. A scanner can capture twice and keep the better run.** The commitment (D3) stops dropping samples within a run,
not discarding a run. *Change:* commitments are anchored where a log is available, so a discarded commitment is
visible. *Open:* without a log this is unmitigated.

**R9. The path fingerprint is self-reported.** D6 compares it with the reader's expectation, but below L3 the scanner
wrote both the measurement and could copy the expectation. It catches the honest mistake (a developer key, the wrong
gateway version), which is the common case, and not fraud. The design says this in the same words VSLA uses for N2.

**R10. A model identifier is not evidence of what is served.** The migration guide describes the new model's
identifier as fixed with no date suffix. The profile therefore does not infer stability from an unchanged identifier.
*Change:* refresh is part of the default, not an option. This finding makes no claim that any provider changes what an
identifier serves.

**R11. Repeated refreshes inflate false alarms.** A weekly test at a fixed threshold will eventually fire.
*Change:* a refresh alarm triggers one confirmatory rerun before it is reported. *Open:* a proper sequential
procedure (alpha spending) is not specified.

**R12. Adaptive sampling biases estimates.** Choosing where to sample from the model's own behaviour creates
selection bias; Kossen et al. show the bias and a reweighting that removes it. *Change:* adaptively drawn samples are
used for discovery only and the suite bound uses the uniform pass. Reweighted estimation is left out of v0.1.

**R13. Code-world probes may not predict application behaviour.** They give exact labels, contain no patient data and
regenerate from seeds, which is why the design wants them. The source paper reports its gains for fine-tuning small
models, says cross-task transfer is weak without shared skill, and is scoped to symbolic state. None of that
establishes that a deviation in a code world predicts one in a summarisation or messaging application.
*Change:* the experiment tests the transfer (H5) and labels it exploratory. Code-world probes do not stand in for
replay until that is measured.

**R14. Truncation may dominate the naive swap.** Under an unchanged `max_tokens`, mandatory thinking and a tokenizer
that counts more tokens both eat the same budget. This is a hypothesis from the migration guide, not a measurement.
*Change:* truncation rate is a pre-specified operational endpoint and `truncated` is an outcome key.

**R15. Refusals may move in biomedical contexts.** The guide lists additional refusal categories on the new model,
one of them named for biology. Whether clinical content triggers it is unknown. *Change:* `refusal` with its category
is an outcome key and refusal rate is an operational endpoint, reported per pack.

**R16. Reasoning is not observable.** Reasoning text is omitted by default on the new model and summarised at best.
*Change:* transcripts commit to visible content and the design forbids treating reasoning text as evidence of how an
answer was reached.

**R17. Cost and load of capture by default.** Every deployment, every model adoption, every context-pack change
triggers a capture through the production path. Phase 0 of the experiment (six packs) is about 199,000 calls and
5,600 USD before contingency. *Change:* design.md now prices upkeep per application per year (about 1,200 to 2,600 USD at list,
mostly refresh). *Open:* an institution with dozens of applications needs a budget rule (risk tier sets probe count, k
and refresh rate) that the profile only sketches.

**R18. Judge models drift too.** A judge is a model behind an API and can be retired mid-study. *Change:* programmatic
graders first; the judge is pinned in the bill of materials, is of a different family from the subject (VSLA's
reviewer-diversity rule, P-10, applied to grading), and is validated against human labels in the experiment.

**R19. Clinical risk is outside the profile.** Risk tiers and margins decide what counts as acceptable and the
profile cannot set them. *Change:* they are required fields that an owner fills and signs. *Open:* no guidance on how.

**R20. Regulatory status is outside the profile.** If an application is a device software function, replacing its
model may be a modification under the manufacturer's change control; the FDA has final guidance on predetermined
change control plans for AI-enabled device software functions. A signed baseline and scan could serve as evidence
in such a process. Whether they do is a regulatory judgement this document does not make.

**R21. Fit with this repository.** VSLA is about vulnerability disclosure. This profile shares its primitives and
its way of stating what each check proves, and nothing of its subject. The maintainers may reasonably want it in its
own repository. *Change:* everything lives under `extensions/drift` and three new files in `schema/`, `tools/` and
`tests/`; `spec/v1.0` and the reference verifier are untouched; the predicate types are marked proposed.

## Minor

**R22.** No countersigned outcome ledger. The scanner's track record is the natural reuse of VSLA's ledger and rubric
and is deferred.
**R23.** No signed example files are checked in; the tests build them with fresh keys on every run.
**R24.** The suite bound uses a normal approximation and refuses under 30 probes. A bootstrap would be better for
skewed differences.
**R25.** D7's thresholds (10% coverage, q = 0.10) are placeholders with no data behind them.

## What survived review unchanged

- Treating the deployment, not the model, as the subject.
- Capturing through the production path only.
- The bill of materials, the Merkle commitment, DSSE envelopes and canonical JSON, taken from VSLA as they are.
- The cap at L2 for anything API-served.
- Using PHI-free probes on both a covered and a plain path to separate what the path contributes.

## References

- L. Chen, M. Zaharia, J. Zou. How is ChatGPT's behavior changing over time? [arXiv:2307.09009](https://arxiv.org/abs/2307.09009)
- W. Ma, C. Yang, C. Kästner. (Why) Is My Prompt Getting Worse? Rethinking Regression Testing for Evolving LLM APIs. CAIN 2024. [arXiv:2311.11123](https://arxiv.org/abs/2311.11123)
- S. Yan et al. Positive-Congruent Training: Towards Regression-Free Model Updates. CVPR 2021. [arXiv:2011.09161](https://arxiv.org/abs/2011.09161)
- J. Kossen, S. Farquhar, Y. Gal, T. Rainforth. Active Testing: Sample-Efficient Model Evaluation. ICML 2021. [arXiv:2103.05331](https://arxiv.org/abs/2103.05331)
- I. Gao, P. Liang, C. Guestrin. Model Equality Testing: Which Model Is This API Serving? ICLR 2025. [arXiv:2410.20247](https://arxiv.org/abs/2410.20247)
- J. Schwoebel et al. World-Time Compute with Verified Code World Models. [arXiv:2609.09163](https://arxiv.org/abs/2609.09163)
- Y. Benjamini, Y. Hochberg. Controlling the false discovery rate. J. R. Stat. Soc. B 57 (1995).
- Anthropic. Claude Opus 5.5 migration guide. <https://platform.claude.com/docs/en/models/opus-5-5/migration-guide> (read 2026-12-04)
- Anthropic. Model deprecations. <https://platform.claude.com/docs/en/about-claude/model-deprecations> (read 2026-12-04)
- Anthropic. Business Associate Agreements for commercial customers. <https://privacy.claude.com/en/articles/8114513-business-associate-agreements-baa-for-commercial-customers> (read 2026-12-04)
- FDA. Marketing Submission Recommendations for a Predetermined Change Control Plan for Artificial Intelligence-Enabled Device Software Functions. <https://www.fda.gov/regulatory-information/search-fda-guidance-documents/marketing-submission-recommendations-predetermined-change-control-plan-artificial>
