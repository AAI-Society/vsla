# Design: the behaviour-drift profile (draft v0.1)

This profile applies VSLA's primitives to a different claim. A VSLA disclosure says "this code has this bug". A drift
statement says "this deployment behaved like this on these probes at this time", so that a later scan can say "and now
it behaves differently, here". It is a draft, it is not part of VSLA v1.0, and it changes nothing under `spec/v1.0`.

The motivating case: an institution runs applications on one model version through a compliance-configured API, the
provider retires that version, and the applications move to a newer one. Some of them will behave differently. The
profile exists so that the institution can find where, with stated error rates, after the old model can no longer be
called.

## Terms

**Deployment.** The triple (model, deployment path, context pack). The deployment is the subject of every statement.
A model alone is never the subject, because the same model reached through two paths, or driven by two system
prompts, is two things that can drift independently.

**Deployment path.** Everything between the application and the weights that the operator can name: the platform the
request goes to, the compliance configuration, the data-retention mode, the region, the institution's own gateway
(de-identification proxy, filters, prompt wrappers) with its version and digest, the enabled features and beta
headers, and whether a router or server-side fallback may answer with another model.

**Context pack.** What makes an application's requests that application's: system prompt, tool definitions, request
parameters, graders and rubric, and a risk tier assigned by the application's owner. Committed by one digest.

**Probe.** One input to the deployment. A *synthetic* probe contains no patient data and can be stored, signed and
shared (authored cases, or instances drawn from verified code worlds, where the correct answer is known exactly). A
*replay* probe is sampled from the application's real traffic and never leaves the boundary it was recorded in.

**Sample.** One response to one probe. Each probe is sampled *k* times, because one response from a stochastic system
says little about its distribution.

**Grader.** Code that maps a sample to `pass` (true, false, or null when there is no ground truth) and an **outcome
key** (a canonical answer, a tool-call sequence hash, `refusal`, `truncated`, `error:<status>`). Programmatic graders
come first. A judge model, when one is used, is a model in the bill of materials with role `judge`.

**Baseline.** The signed account of a deployment's samples on a committed probe set, captured when the deployment
adopted its model. **Scan.** The same account for a later deployment, plus its comparison with a named baseline.

**Scanner.** The agent that captures and compares; VSLA's finder. **Witness.** A party that draws its own samples of
the same probes through its own access while the model is still served; the closest thing to VSLA's re-executing
platform. **Owner.** The party accountable for the application; VSLA's maintainer.

**Sentinel tier, coverage tier.** The two halves of a probe set. Sentinel probes are the highest-risk cases, sampled
deep. Coverage probes are the rest, sampled broad. The split exists because of a constraint the next section states.

## The constraint that shapes everything

A retired model cannot be sampled again. Whatever the baseline holds is all the evidence about the old behaviour
there will ever be, and three consequences follow.

1. **The baseline's k bounds what any later scan can detect.** With k = 5 on both sides the smallest p-value a
   per-probe test can return is 1/252, which does not survive false-discovery control across 400 probes when the probe
   is the only regression. Drawing more samples from the new model does not rescue a thin baseline for partial
   regressions. `tools/drift_power.py` prints the table.
2. **The probe set cannot be extended later.** A probe nobody baselined has no old behaviour to compare with.
   Adaptive sampling can therefore only choose where to spend samples of the *new* model, or run while both models are
   still served.
3. **The response bodies must be kept, not only the grades.** Graders and judges change. If the baseline holds grades
   alone, a grader fix after retirement makes old and new grades incomparable. With bodies, both sides are regraded by
   the same grader version at scan time.

## Lifecycle

**1. Adopt (the default).** The gateway, or an SDK wrapper where there is no gateway, computes the deployment digest
of every request. The first request under a digest it has not seen marks the deployment *unbaselined* and schedules a
capture. Baseline capture is on by default; turning it off for a deployment is an explicit, signed waiver by the
owner, which is recorded. Whether an unbaselined deployment may serve production traffic is the institution's policy.
The profile's recommendation is that a high-risk-tier deployment may not.

**2. Commit.** Before the first sample, the scanner signs a commitment to the probe-set digest, k, the context-pack
digest and the path digest. Without it, "the scanner dropped the samples it disliked" is invisible to a Merkle root,
exactly as omission before signing is invisible in VSLA (threat T2).

**3. Capture.** k samples per probe, sent through the production path with the production credentials. Every sample
is recorded, including errors, refusals and truncations; a failed call is an outcome, not a gap. Samples of one probe
are spread across the capture window instead of sent back to back.

**4. Sign and anchor.** One leaf per sample goes into an RFC 6962 tree; the statement carries the root. The statement
(or its digest) is anchored in a transparency log by one of VSLA's two anchor forms, so that "captured before the
model was retired" rests on more than the scanner's clock.

**5. Witness (optional; needed for level 2).** While the model is still served, a witness samples at least a tenth of
the synthetic probes through its own access and its samples are checked against the scanner's. This step has a
deadline that cannot be moved: after retirement nobody can do it.

**6. Refresh.** On a schedule, the sentinel tier is sampled again at its baseline k and compared with the baseline by
the same tests. A refresh that differs means the path or the served model changed while its identifier did not. The
profile does not rely on a model identifier to say what is served: an identifier with no snapshot date in it carries
no such information, and a gateway can change under any identifier. A refresh alarm triggers one confirmatory rerun
before anyone is paged, because a scheduled test repeated every week will eventually cross any fixed threshold.

**7. Re-baseline.** A change in the context-pack digest, the path digest, the model, or a grader is a new deployment
and schedules a new capture while the current model is still served.

**8. Scan.** At an upgrade the new deployment is committed, captured at k′ ≥ k per probe, compared, and the scan
statement names its baseline by digest.

**9. Triage and mitigation.** Flagged probes are clustered into failure modes. A candidate mitigation (a parameter, a
prompt edit, structured outputs) is tested against its cluster and against the sentinel tier, which catches a fix
that breaks something else.

**10. Outcome.** The owner records whether each flagged cluster was a real regression. A countersigned ledger of these
outcomes, on VSLA's model, is left for a later revision.

## Before any sampling: the contract check

Some upgrade breakage is documented by the provider and is deterministic: a parameter that now returns an error, a
default that changed, a response whose first content block is no longer text. A linter over the context pack's
request template finds these without one model call, and they should be fixed (or deliberately left, in the *naive
swap* arm of an experiment) before a scan spends samples on them. The profile treats the provider's migration guide
as an input to the scan, not as something the scan rediscovers.

## What a leaf holds

```json
{"seq": 0, "kind": "measure", "harness": {"sha256": "…"}, "contextPack": {"sha256": "…"}, "path": {"sha256": "…"}}
{"seq": 1, "kind": "sample", "probe": "p017", "sample": 0, "request": {"hmac-sha256": "…"}, "response": {"hmac-sha256": "…"},
 "responseModel": "claude-opus-4-6", "stopReason": "end_turn", "pass": true, "key": "K+ 3.1 → replace",
 "usage": {"inputTokens": 1480, "outputTokens": 612, "latencyMs": 9100}}
```

Request and response digests are **keyed** (HMAC-SHA-256 under a per-leaf key derived from a per-baseline salt held
inside the boundary). VSLA's leaves use plain SHA-256, which is right for prompts about code and wrong for short
clinical strings that an attacker can enumerate. A leaf is opened to a third party by revealing its body and its
leaf key; the salt is never revealed, because it would open every other leaf to enumeration. `responseModel` is recorded per sample because it is the endpoint's own account of what answered.
Reasoning text is not committed: where the endpoint returns it omitted or summarised, the transcript commits to what
was visible and claims nothing about what was not.

## The statements

Both are in-toto Statement v1 in a DSSE envelope with payload type `application/vnd.in-toto+json`, over RFC 8785
canonical JSON, like every VSLA statement. Predicate types `https://vsla.dev/drift/baseline/v0` and
`https://vsla.dev/drift/scan/v0` are **proposed** names and are registered nowhere. The baseline schema is
[`schema/drift-baseline-v0.schema.json`](../../schema/drift-baseline-v0.schema.json).

| Field | Contents |
|---|---|
| `scanner` | `identity`, `publicKey`, `operator`, `harness {name, version, digest}` |
| `mbom.models[]` | as in VSLA, with `role: subject` or `judge` |
| `path` | `platform`, `complianceConfiguration`, `dataRetention`, `region?`, `gateway?`, `features[]`, `betaHeaders[]`, `fallback`, `digest` |
| `contextPack` | `name`, `version`, `digest`, `riskTier` |
| `probeSet` | `digest`, `count`, `sources {synthetic, replay}`, `commitment` (digest of the signed commitment) |
| `sampling` | `k`, and the request parameters that govern sampling on that model |
| `transcript` | `algorithm`, `root`, `leafCount`, `salted` |
| `baseline` (scan only) | digest of the baseline statement compared with |
| `result` (scan only) | the comparison policy, digests and counts of regressed and changed probes, the suite bound and verdict, and how many probes were present on one side only |
| `timestamps` | `startedAt`, `finishedAt` |

## Verifying a baseline

Each check is external or structural, in VSLA's sense. `tools/drift_reference.py` implements them and
`tests/test_drift.py` pins one failing input per check.

| # | Level | Kind | Check |
|---|---|---|---|
| D1 | L1 | structural | The envelope parses, the payload is byte-canonical, the predicate type is the baseline type and the predicate validates against the schema. |
| D2 | L1 | external | A `scanner:` signature verifies under a pinned key that is valid at `finishedAt`, and `scanner.publicKey` is that key. |
| D3 | L1 | structural | The commitment is signed by the same key, its digest is the one the statement names, it binds the same probe set, k, context pack and path, and `committedAt` is not after `startedAt`. |
| D4 | L1 | structural | The leaves' root and count equal the statement's, leaf 0 is a `measure` leaf, and the sample leaves are exactly k per committed probe, no more and no fewer. |
| D5 | L1 | structural | Every sample's `responseModel` is a model the bill of materials names. |
| D6 | L2 | external | The path digest and the context-pack digest equal the reader's own expectation, in the statement and in leaf 0. |
| D7 | L2 | external | A witness's own samples cover at least 10% of the probes and no probe differs from the scanner's samples under the comparison rules at q = 0.10. |

Levels: **L0** no statement. **L1** D1 to D5: the scanner signed a complete account of a committed run. **L2** adds D6
and D7: the path is the one the reader expected and somebody else saw the same behaviour. There is **no L3 for an
API-served model**, for VSLA's own reason: nobody but the provider can measure it. For self-hosted open weights,
VSLA's Environment pillar at L3 applies unchanged and is not re-implemented here.

Replay probes cannot be witnessed from outside the boundary, so a baseline made only of replay probes stops at L1 for
any outside reader. That is the honest answer, and it is one reason a baseline should carry synthetic probes as well.

D6 is external in form only below L3, as N2 is in VSLA: the scanner measured its own path and could copy the reader's
expectation into the statement. It detects an honest mistake (a baseline captured with a developer key, or through
the wrong gateway version) and not fraud.

## Comparing a scan with a baseline

**Graded probes.** Per probe, a one-sided Fisher exact test of "the pass probability went down" on (passes of k) against
(passes of k′). Across the probes of one context pack, Benjamini-Hochberg control at level q. Probes flagged this way
are *regressed*.

**The suite.** Per probe, the difference in pass rate; across probes, a one-sided lower confidence bound on the mean
difference. The upgrade is *non-inferior* on that pack when the bound is above −margin, with the margin set per risk
tier before the scan. This is the test that sees many small regressions that no per-probe test can.

**Ungraded probes.** A seeded permutation test on the total-variation distance between outcome-key distributions,
again under Benjamini-Hochberg. Probes flagged this way are *changed*, which is a weaker word than regressed on
purpose: without ground truth the test cannot say which side was right.

**Operational endpoints.** Refusal rate, truncation rate, error rate, output tokens and latency, each compared per
pack. These are behaviour too, and after an API-contract change they may move more than answer quality does.

**Probes on one side only** are reported by name. A probe that was in the baseline and is missing from the scan is
how a regression gets hidden.

**Calibration.** Thresholds are checked by an A/A comparison: the same deployment against itself, captured twice. Its
false-alarm rate is measured, not assumed.

**Why outcomes and not strings.** Two-sample tests on raw completions assume both sides decode the same way. Across a
version boundary that can be false by construction: the newer model may reject the sampling parameters the older one
accepted and may reason before every answer. The comparison is therefore made on graded outcomes and outcome keys.

**Adaptive sampling.** After the first pass at k′ = k, extra samples of the new model may be directed to probes whose
p-values are near the threshold. Those extra samples serve discovery and clustering. The suite bound is computed from
the uniform first pass only, because an estimate over adaptively chosen points is biased unless it is reweighted.

## What it costs to keep

A baseline is cheap. Keeping it meaningful is where the cost is, and most of that cost is refresh. The figures are
for one single-turn application with the two-tier probe set (100 sentinel probes at k = 20, 300 coverage probes at
k = 8), on `claude-opus-5-5` at list price, assuming 1,500 input and 600 output tokens per call, six context-pack
changes and two model upgrades a year. All of them come from `python tools/drift_power.py`, and the token averages
and the yearly counts are assumptions, not measurements.

| Item | Calls per year | USD per year at list |
|---|---|---|
| Baseline on adoption, once | 4,400 | 79 |
| Re-baseline on 6 context-pack changes | 26,400 | 475 |
| Scan at 2 model upgrades, with 20% top-up | 10,560 | 190 |
| Refresh, weekly | 104,000 | 1,872 |
| Refresh, monthly | 24,000 | 432 |
| **Total with weekly refresh** | **145,360** | **2,616** |
| **Total with monthly refresh** | **65,360** | **1,176** |

Through the provider's batch interface at its listed 50% discount, the totals are 1,308 and 588 USD. For an
institution with twenty such applications they are about 52,000 and 24,000 USD a year at list. An agentic
application costs several times more per call and cannot be batched turn by turn.

What the table says about the design:

- **The one-time capture is the smallest line and the only one that cannot be bought later.** Skipping it saves
  79 USD and forfeits every later comparison with that model.
- **Refresh frequency is the budget decision.** It is 72% of the weekly total. A refresh rate should follow the risk
  tier, and the profile does not yet say how.
- **Prompt churn costs more than model upgrades.** Six prompt changes cost two and a half times what two upgrades
  do, because each one is a new deployment that needs its own baseline.
- **Cost is linear in probes times samples.** Halving k halves the bill and, by the power table, removes the
  ability to see anything short of an outright flip. That trade is the reason for two tiers.

API spend is not the main cost. Building one context pack with graders that a clinical owner will sign is an
estimated 20 to 40 hours of work, and keeping it current an estimated 2 to 4 hours a month; these are estimates
with no data behind them. The experiment that would test the profile once, on six synthetic applications, is
priced in the [protocol](experiment-protocol.md#9-budget) at about 5,600 USD of API calls and 200 to 276 hours.

## Threats

VSLA's three words are used as in `spec/v1.0/threats.md`.

| Id | Threat | Status | How | Residual |
|---|---|---|---|---|
| DT1 | Baseline edited after signing | Defeated at L1 | Merkle root over every sample (D4) | none |
| DT2 | Cherry-picked samples or probes | Mitigated at L1 | commitment before the run, completeness against it (D3, D4) | a scanner can run the whole capture twice and keep the better run; anchoring commitments makes a discarded one visible |
| DT3 | Baseline captured after the model or path already changed, and backdated | Mitigated with an anchor | log inclusion upper-bounds the capture time | an unanchored baseline has only the scanner's clock |
| DT4 | Baseline captured on the wrong path | Mitigated at L2 | the reader's expectation (D6) | the path is self-reported below L3 |
| DT5 | Another model answered some samples (router, fallback) | Recorded at L1 | `responseModel` per sample (D5) | the field is the endpoint's own word |
| DT6 | Grader or judge changed between baseline and scan | Mitigated | bodies are kept and both sides regraded by one grader version; the judge is in the bill of materials | a judge that is itself retired |
| DT7 | Probes leak and the model is tuned to them | Mitigated | digests only in statements; probe bodies private; code-world probes regenerate from seeds | a provider that sees the traffic sees the probes |
| DT8 | Patient data recovered from digests | Mitigated | keyed digests, one key per leaf; the salt stays inside the boundary | whether a salted digest of patient data may leave the boundary is the privacy officer's decision, not this profile's |
| DT9 | Hidden change inside the path (provider-side or gateway-side) under an unchanged identifier | Recorded | refresh against the baseline | the cause is not attributable from outside |
| DT10 | Scanner raises false alarms, or misses | Recorded | A/A calibration; owner-recorded outcomes | no countersigned ledger in v0.1 |

## What the profile does not do

- It does not say why behaviour changed. It says that it changed, on which probes, on which path.
- It does not say a change is clinically harmful. The risk tier and the margin are the owner's judgement.
- It does not make a thin baseline thick. The power table is the limit.
- It does not replace the provider's migration guide or a development-environment test of the application.
- It does not settle whether an application is a regulated device or what its change-control obligations are.
