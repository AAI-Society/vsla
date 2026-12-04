# Extension: behaviour-drift profile (draft v0.1)

**Status: a proposal and an experiment plan. Not part of VSLA v1.0. Nothing here has been measured.**

VSLA grades a vulnerability disclosure one machine sends another. This extension asks whether the same primitives
(a model bill of materials, a Merkle-committed transcript, DSSE statements, somebody other than the author checking
the evidence) can answer a different question that comes up whenever a deployed model is replaced:

> This application ran on model version A through this API path. Version A is being retired and the application now
> runs on version B. Where does it behave differently, and how sure are we?

The difficulty is that once version A is retired nobody can sample it again. So the profile's first rule is that a
deployment captures a signed baseline **by default when it adopts a model**, and everything else follows from what
that baseline must contain to be useful later.

| Document | What it is |
|---|---|
| [design.md](design.md) | The profile: terms, lifecycle, statements, checks D1 to D7, comparison rules, what it costs to keep, threats |
| [design-review.md](design-review.md) | The review that produced the design: 25 findings, what changed for each, what is still open |
| [experiment-protocol.md](experiment-protocol.md) | A protocol to test the profile on a real upgrade before the older model is retired, with hypotheses, arms, sample sizes, budget, dates and a launch checklist |

Code and schema, all new files:

| File | What |
|---|---|
| [`schema/drift-baseline-v0.schema.json`](../../schema/drift-baseline-v0.schema.json) | the baseline predicate |
| [`tools/drift_reference.py`](../../tools/drift_reference.py) | commitments, statements, checks D1 to D7 and the comparison, on samples somebody else collected; calls no model |
| [`tools/drift_power.py`](../../tools/drift_power.py) | regenerates every sample-size, power and budget number in the protocol |
| [`tests/test_drift.py`](../../tests/test_drift.py) | 20 tests: the statistics against closed forms, and one failing input per check |

```bash
python -m pytest -q tests/test_drift.py
python tools/drift_power.py
python tools/drift_reference.py compare baseline-samples.json scan-samples.json --q 0.10 --margin 0.05
```

## What is borrowed from VSLA and what is not

Borrowed unchanged: canonical JSON, DSSE, the RFC 6962 transcript tree, the bill of materials, the two anchor forms,
the external/structural distinction, the three words *defeated*, *mitigated* and *recorded*, and the rule that an
API-served model cannot exceed L2.

Not borrowed, because it does not carry over: VSLA's evidence rule. A finding is a test that fails at a pinned
revision and that the receiver re-executes. A behaviour change is a shift in a distribution of outputs from a system
that cannot be pinned and, after retirement, cannot be re-executed at all. The profile replaces re-execution with a
witness who samples while the model is still served, and replaces pass/fail with tests that have stated error rates.

## The three things most likely to be wrong

1. The sample sizes rest on a guessed standard deviation of per-probe differences. The experiment's A/A arm measures
   it.
2. Probes generated from verified code worlds may not predict how a summarisation or messaging application changes.
   The experiment tests that and calls the test exploratory.
3. The profile may not belong in this repository. It shares VSLA's machinery and none of its subject.
