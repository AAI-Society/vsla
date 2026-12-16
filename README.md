<p align="center">
  <img src="assets/banner.svg" alt="vsla: on what basis should one machine believe another machine's bug report?" width="100%">
</p>

<h3 align="center">Supply-chain Levels for Machine-to-Machine Vulnerability Disclosure.</h3>

<p align="center">
  <img alt="Spec v1.0 rev 5" src="https://img.shields.io/badge/spec-v1.0%20rev%205-CFFF04?style=flat-square&labelColor=0A0A0A">
  <img alt="in-toto" src="https://img.shields.io/badge/provenance-in--toto%20%2B%20DSSE-CFFF04?style=flat-square&labelColor=0A0A0A">
  <img alt="Merkle" src="https://img.shields.io/badge/transcript-RFC%206962%20Merkle-CFFF04?style=flat-square&labelColor=0A0A0A">
  <img alt="Implementation" src="https://img.shields.io/badge/implementation-qudisclose-CFFF04?style=flat-square&labelColor=0A0A0A">
  <img alt="Tests" src="https://img.shields.io/badge/reference%20verifier-75%20tests-CFFF04?style=flat-square&labelColor=0A0A0A">
  <img alt="License" src="https://img.shields.io/badge/spec-CC%20BY%204.0-CFFF04?style=flat-square&labelColor=0A0A0A">
</p>

<p align="center">
  <a href="paper/vsla.pdf">Paper</a> ·
  <a href="paper/formal/vsla-formal.pdf">Formal paper</a> ·
  <a href="spec/v1.0/README.md">Specification</a> ·
  <a href="spec/v1.0/conformance.md">Conformance</a> ·
  <a href="schema/examples">Examples</a> ·
  <a href="OVERVIEW.md#install">Install</a> ·
  <a href="OVERVIEW.md">Overview (text)</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CITATION.cff">Cite</a>
</p>

---

## Contents

| Document | What it holds |
|---|---|
| [Overview](OVERVIEW.md) | the full text version of this page, with install steps |
| [Specification](spec/v1.0/README.md) | index of the v1.0 specification |
| [Levels](spec/v1.0/levels.md) | L0 to L3 and the three pillars |
| [Tracks](spec/v1.0/tracks.md) | the Finding and Patch ladders |
| [Terminology](spec/v1.0/terminology.md) | defined terms |
| [Threats](spec/v1.0/threats.md) | the 28 threats and where each stops |
| [Requirements](spec/v1.0/requirements.md) | the 52 numbered requirements |
| [Provenance](spec/v1.0/provenance.md) | statement, transcript, receipt and ledger formats |
| [Verification](spec/v1.0/verification.md) | the verification procedure and its 16 checks |
| [Trust rubric](spec/v1.0/trust-rubric.md) | the trust score arithmetic |
| [Families](spec/v1.0/families.md) | vulnerability families and the typed description |
| [Go verifier](implementations/go/README.md) | a second implementation of the verifier, written from the spec, and the gaps it found |
| [Conformance](spec/v1.0/conformance.md) | what a conforming implementation claims, and the tests |
| [FAQ](spec/v1.0/faq.md) | design questions |
| [Signed examples](schema/examples/README.md) | example statements, receipts and ledgers |
| [Negative vectors](schema/negative/README.md) | statements a verifier must reject |
| [Design paper](paper/README.md) | build instructions for both papers |
| [Contributing](CONTRIBUTING.md) | how to propose changes and cut a release |
| [Governance](GOVERNANCE.md) | who decides |
| [Security](SECURITY.md) | reporting a verifier bypass |
| [Code of conduct](CODE_OF_CONDUCT.md) | conduct |
| [Changelog](CHANGELOG.md) | what changed |
| [Cite](CITATION.cff) | citation metadata |

Coordinated vulnerability disclosure was designed for people with inboxes and a 90-day clock. Both ends are now machines: scanners, fuzzers and research agents find bugs at machine speed, and maintainers answer with agents that triage, reproduce, patch and publish. A signed email proves who sent a report. It does not prove the bug is real, that the model named did the work, that the account of the work is complete, or when the maintainer received it. VSLA gives the receiving machine a way to decide how far to trust the sending one.

## What ships

Release [v1.1.0](https://github.com/AAI-Society/vsla/releases/tag/v1.1.0) carries every item below.

| Item | Where | What it does |
|---|---|---|
| Specification v1.0, revision 5 | [spec/v1.0](spec/v1.0/README.md) | levels, 52 requirements, 28 threats, provenance formats, the verification procedure with its 16 checks, the trust rubric, conformance |
| Predicate schema | [schema](schema/vsla-provenance-v1.schema.json) | JSON Schema for `https://vsla.dev/provenance/v1` |
| Signed examples | [schema/examples](schema/examples/README.md) | both tracks at all three levels, with keyrings, ledgers, receipts and an outcome log |
| Negative vectors | [schema/negative](schema/negative/README.md) | 20 statements a verifier must not accept at the level they claim |
| Reference verifier | [src/vsla/verifier.py](src/vsla/verifier.py) | Python package `vsla`: `from vsla import verify, Keyring`, and the `vsla-verify` command |
| Producer library | [src/vsla/build.py](src/vsla/build.py) | `Transcript` and `Disclosure` record a run, build the statement, check the schema and sign; the `vsla-build` command |
| gRPC service and SDK | [proto/vsla/v1/vsla.proto](proto/vsla/v1/vsla.proto) | seven operations behind `vsla-serve`; the Python client is `vsla.client.Client`; other languages generate a client from the proto; install with `pip install "vsla[grpc]"` |
| Second verifier | [implementations/go](implementations/go/README.md) | Go verifier written from the specification; agrees with the reference on all 26 test inputs; 28 specification gaps it found, all answered in the text |
| Differential test | [tools/differential.py](tools/differential.py) | runs both verifiers on the examples and vectors and compares them check by check |
| Example and vector generators | [tools](tools) | `make_examples.py`, `make_negative.py` |
| Papers | [paper](paper/README.md) | the design paper and the formal paper, as PDF and LaTeX, with one build script each |
| Release workflow | [.github/workflows](.github/workflows/release.yml) | a tag `vX.Y.Z` builds the wheel, source archive, schema, vectors, specification and both papers into a draft release |

Not shipped: hardware quote adapters (SEV-SNP, TDX, Nitro), so level 3 is reachable only with the `signed-quote` test environment; a sandbox that re-executes a test; a hook into an agent framework.

## The ladder

<p align="center"><img src="figures/fig-ladder.svg" width="860" alt="The VSLA ladder"></p>

Every level is judged on three pillars: Evidence (is the bug real?), Identity (who says so, and what is their record?) and Environment (can anyone have tampered with the sayer?). The weakest pillar sets the level. Every check is either external (against a pinned key, an expectation the receiver obtained on its own, or the receiver's own execution) or structural (the statement against itself). Only external checks separate the levels.

## Three pillars

<p align="center"><img src="figures/fig-pillars.svg" width="860" alt="Three pillars, three levels"></p>

## Evidence

<p align="center"><img src="figures/fig-evidence.svg" width="860" alt="Evidence by level"></p>

## Checks

<p align="center"><img src="figures/fig-checks.svg" width="860" alt="Every check, external or structural"></p>

## Two tracks

<p align="center"><img src="figures/fig-tracks.svg" width="860" alt="Finding and Patch tracks"></p>

The finder claims a level in its statement. The platform verifies one: the signature, the Merkle root, its own re-execution of the reproduction at the subject revision, the declared channel, the ledger's countersignatures against the keys it pins and the environment quote against its allowlist. The maintainer countersigns the outcome, which lands in the finder's ledger and raises or lowers its score for next time.

## Flow

<p align="center"><img src="figures/fig-flow.svg" width="860" alt="Disclosure flow with VSLA"></p>

## Claimed is not verified

<p align="center"><img src="figures/fig-verified.svg" width="860" alt="Claimed is not verified"></p>

## A statement

<p align="center"><img src="figures/fig-attestation.svg" width="860" alt="Anatomy of a VSLA statement"></p>

## Transcript

<p align="center"><img src="figures/fig-merkle.svg" width="860" alt="Merkle-rooted transcript"></p>

## Receipt

<p align="center"><img src="figures/fig-receipt.svg" width="860" alt="Platform receipt"></p>

## Trust history

<p align="center"><img src="figures/fig-history.svg" width="860" alt="Trust history ledger"></p>

## Ledger consistency

<p align="center"><img src="figures/fig-consistency.svg" width="860" alt="Ledger consistency and outcome commitments"></p>

The full table of 28 threats, with residual risks, is in the threat catalogue. Three words are used precisely: defeated (detected mechanically and treated as L0), mitigated (costlier, still possible) and recorded (it succeeds and is attributable afterwards). Prompt injection is mitigated at every level and eliminated at none. A hunter that never discloses is out of scope by construction.

## Threats

<p align="center"><img src="figures/fig-threats.svg" width="860" alt="Where each threat stops"></p>

## Attacks the reviews found

<p align="center"><img src="figures/fig-attacks.svg" width="860" alt="Attacks demonstrated by the reviews"></p>

## Level 3

<p align="center"><img src="figures/fig-tee.svg" width="860" alt="Level 3 environment"></p>

## qudisclose

<p align="center"><img src="figures/fig-qudisclose.svg" width="860" alt="The qudisclose deployment"></p>

## Pilots

<p align="center"><img src="figures/fig-pilot.svg" width="860" alt="Pilot design"></p>

---

<p align="center"><sub>Specification and papers: CC BY 4.0 · code: Apache-2.0 · <a href="LICENSE-SPEC">LICENSE-SPEC</a> · <a href="LICENSE">LICENSE</a></sub></p>
