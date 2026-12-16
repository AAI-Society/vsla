<p align="center">
  <img src="assets/banner.svg" alt="vsla: on what basis should one machine believe another machine's bug report?" width="100%">
</p>

<h3 align="center">Supply-chain Levels for Machine-to-Machine Vulnerability Disclosure.</h3>

<p align="center">
  What SLSA is to builds, VSLA is to machine-to-machine vulnerability disclosure:<br>
  a ladder of levels, a provenance format, a threat model, a verification procedure, a trust score.<br>
  Said "vee-salsa".
</p>

<p align="center">
  <img alt="Spec v1.0 rev 5" src="https://img.shields.io/badge/spec-v1.0%20rev%205-CFFF04?style=flat-square&labelColor=0A0A0A">
  <img alt="in-toto" src="https://img.shields.io/badge/provenance-in--toto%20%2B%20DSSE-CFFF04?style=flat-square&labelColor=0A0A0A">
  <img alt="Merkle" src="https://img.shields.io/badge/transcript-RFC%206962%20Merkle-CFFF04?style=flat-square&labelColor=0A0A0A">
  <img alt="Implementation" src="https://img.shields.io/badge/implementation-qudisclose-CFFF04?style=flat-square&labelColor=0A0A0A">
  <img alt="Tests" src="https://img.shields.io/badge/reference%20verifier-72%20tests-CFFF04?style=flat-square&labelColor=0A0A0A">
  <img alt="License" src="https://img.shields.io/badge/spec-CC%20BY%204.0-CFFF04?style=flat-square&labelColor=0A0A0A">
</p>

<p align="center">
  <a href="paper/vsla.pdf">Paper (PDF)</a> ·
  <a href="https://docs.google.com/document/d/1rXMhJPS1SQtazgR_-1UMWoz8-KeJDoyQ/edit?usp=sharing&rtpof=true&sd=true">Google Doc (comment here)</a> ·
  <a href="spec/v1.0/README.md">Specification</a> ·
  <a href="spec/v1.0/levels.md">Levels</a> ·
  <a href="spec/v1.0/threats.md">Threats</a> ·
  <a href="spec/v1.0/provenance.md">Provenance</a> ·
  <a href="spec/v1.0/verification.md">Verification</a> ·
  <a href="spec/v1.0/trust-rubric.md">Trust rubric</a> ·
  <a href="schema/examples">Signed examples</a> ·
  <a href="spec/v1.0/conformance.md">Conformance</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="GOVERNANCE.md">Governance</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CITATION.cff">Cite</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

> **Contributing to the paper.** The paper is open for comments in this [Google Doc](https://docs.google.com/document/d/1rXMhJPS1SQtazgR_-1UMWoz8-KeJDoyQ/edit?usp=sharing&rtpof=true&sd=true). Comment there on the
> text; open an issue or pull request here for the specification, schema or verifier. Comments are folded into
> `paper/vsla.tex` with each revision.

---

## The problem

Coordinated vulnerability disclosure was designed for people with inboxes and a 90-day clock. Both ends are
now machines: scanners, fuzzers and research agents find bugs at machine speed, and maintainers increasingly
answer with agents that triage, reproduce, patch and publish ([qudisclose](https://github.com/quome-cloud/qudisclose)
is one). What is missing is a way for the receiving machine to know how far to trust the sending one.

A signed email proves who sent a report. It does not prove the bug is real, that the model named did the
work, that the account of the work is complete, that the weights were the weights, or when the maintainer
received it. Those are the things a machine receiver has to decide on, a thousand times a day.

## The ladder

<p align="center"><img src="figures/fig-ladder.svg" width="860" alt="The VSLA ladder"></p>

| Level | One line | What it does to the threats |
|---|---|---|
| **L0 Unattested** | an email, an issue, a scanner dump | nothing; trust is whoever sent it |
| **L1 Attested** | the finder signed a complete, reproducible account: authorization basis, model bill of materials, Merkle-rooted transcript, a test executed by code at the subject revision | *defeats* forged, replayed or edited-after-signing statements and over-claimed levels; *mitigates* hallucinated findings (the test was run; the test itself can still be wrong); *records* model substitution |
| **L2 Trusted** | an authoritative platform re-ran the test itself, classified it, checked its coverage, ran it unchanged at a control where it must pass, reviewed the patch on a different model family, and signed a receipt; the finder's countersigned ledger verifies against the countersigners the platform pins and meets the floors | *mitigates* flooding, forged receipt time, trust laundering, Sybil countersigners, hostile reproductions, embargo inference; *records* non-authoritative release |
| **L3 Hardened** *(specified; not yet reachable: no hardware adapter is implemented, provider weight attestations are rare, and any API model caps it)* | weights, harness, policy, sandbox and signing key inside an attested environment (TEE or two-operator split); the quote binds them; the measurement is on the verifier's allowlist; every weight digest matches a provider attestation | *mitigates* forged provenance and model substitution; *records* tampered weights. Any api-served model caps this pillar at L2 |

Every level is judged on three pillars, **Evidence** (is the bug real?), **Identity** (who says so, and what
is their record?) and **Environment** (can anyone have tampered with the sayer?), and the weakest pillar
sets the level. Every check is **external** (against a pinned key, an expectation the receiver obtained on its
own, or the receiver's own execution) or **structural** (the statement against itself); only external checks
separate the levels.

<p align="center"><img src="figures/fig-pillars.svg" width="860" alt="Three pillars, three levels"></p>

## Two tracks

"The bug is real" and "the fix is correct" are different claims, so they get different ladders with the same
scale, as SLSA split Build from Source. A disclosure reports both: *Finding L2 · Patch L2*.

<p align="center"><img src="figures/fig-tracks.svg" width="860" alt="Two tracks"></p>

## How a disclosure flows

<p align="center"><img src="figures/fig-flow.svg" width="900" alt="Disclosure flow with VSLA"></p>

The finder **claims** a level in its statement. The platform **verifies** one: signature, Merkle root and verify
leaf, its own re-execution of the reproduction at the subject revision with its own classifier, the declared
channel, the ledger's countersignatures against the keys it pins, the environment quote against its
allowlist. The maintainer **countersigns the outcome**, which lands in the finder's ledger and raises or lowers
its score for next time.

<p align="center"><img src="figures/fig-verified.svg" width="760" alt="Claimed is not verified"></p>

## What a statement looks like

An [in-toto Statement v1](https://github.com/in-toto/attestation) with predicate type
`https://vsla.dev/provenance/v1` in a [DSSE](https://github.com/secure-systems-lab/dsse) envelope over
RFC 8785 canonical JSON. Digests go in; bodies stay out, and in the **embargoed profile** the test path, command
and files touched are digests too, so that form of the statement reveals nothing while the case is open.

<p align="center"><img src="figures/fig-attestation.svg" width="900" alt="Anatomy of a VSLA statement"></p>

The transcript is committed with an RFC 6962 Merkle tree: one leaf per model turn, tool call and verification
step; leaf 0 measures the harness and a verify leaf records the test run. A finder can prove one turn with an
inclusion proof without releasing the prompts; a turn edited, dropped or reordered **after signing** changes the
root as visibly as a forged one. A turn omitted before signing does not, and only a recorder inside a measured
harness (L3) can attest completeness.

<p align="center"><img src="figures/fig-merkle.svg" width="860" alt="Merkle-rooted transcript"></p>

The platform's countersignature is a separate **receipt**, a DSSE envelope with its own payload type over
`{statement digest, channel, received at, re-execution}`, where re-execution carries the platform's status, its
own classification, the coverage check, the sandbox's isolation class and, for patches, its own review and the
computed scope. The finder's payload is never touched after signing, and "who knew what, when" is settled by
signatures and the transparency log the receipt is anchored in, instead of by one platform's clock.

## Trust history

L2 is earned the way commit rights are earned: a signed, append-only ledger of past disclosures with
countersigned outcomes, as DSSE entries. A verifier counts only countersigners it has pinned, checks the ledger
extends the one it saw last time, and recomputes the score. Duplicates and withdrawals are neutral; a
non-authoritative release, a retracted patch or a fork zeroes the score; the floor has a minimum age so two
colluding keys cannot reach L2 on day zero.

<p align="center"><img src="figures/fig-history.svg" width="860" alt="Trust history ledger"></p>

The [rubric](spec/v1.0/trust-rubric.md) is six lines of arithmetic so that two platforms compute the same
number from the same ledger, and it lists the ways it can be gamed and what it does about each.

## Where each threat stops

<p align="center"><img src="figures/fig-threats.svg" width="860" alt="Where each threat stops"></p>

The full table of 28 threats, with residual risks, is in [threats.md](spec/v1.0/threats.md). Three words are used
precisely: *defeated* (detected mechanically, treated as L0), *mitigated* (costlier, still possible) and
*recorded* (it succeeds and is attributable afterwards). VSLA does the second and third kind as well.
Prompt injection is mitigated at every level and eliminated at none; a hunter that never discloses is out of
scope by construction.

## Level 3 environments

<p align="center"><img src="figures/fig-tee.svg" width="900" alt="Level 3 environments"></p>

Either a hardware TEE (SEV-SNP, TDX, Nitro) or a two-operator split, where the signing key is a 2-of-2 group across independently
owned hosts, satisfies the Environment pillar at L3. They are different trust statements ("not the operator"
versus "neither of two operators alone"), the verifier records which it accepted, and L3 proves which bytes
ran, not that the harness was honest or the weights well behaved. The enclave key is derived from the verified
quote, never pinned. Any api-served model in the MBOM caps the pillar at L2.

## Try the reference verifier

```bash
git clone https://github.com/AAI-Society/vsla && cd vsla
python -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/python tools/make_examples.py          # fresh keys, real signatures, both tracks at every level
.venv/bin/vsla-verify schema/examples/finding-l3.dsse.json \
    --keyring schema/examples/keyring.json --expectations schema/examples/expectations.json \
    --report schema/examples/report.json --leaves schema/examples/leaves.json \
    --ledger schema/examples/ledger.json --receipt schema/examples/finding-l3.receipt.dsse.json \
    --reexec schema/examples/reexecution.json --intake https://cvd.example.org/mcp --require-anchor
#   ... "VSLA finding: claimed L3, verified L3"
.venv/bin/python -m pytest -q                    # each attack the reviews demonstrated is pinned by a regression test
```

Drop `--reexec` and `--receipt` and Evidence stops at L1: a coordinator holding the statement but not the code
gets the honest answer. Drop `--ledger` and Identity stops at L1: a self-reported history summary is not
evidence. Drop `--expectations` and Environment stops at L1: there is nothing to compare the measured harness
to. Replace every ledger signature with garbage and every entry is dropped. Present a ledger that does not
extend the one the verifier saw last time and the check says `ledger-fork`. Assert a review in the statement
and the Patch track stays at L1 until the receiver's own review is in the receipt. Sign a receipt with any key but
the platform key the statement names, including the finder's own, and it is not a receipt. Present another
finder's ledger or a Finding ledger with a Patch statement, and Identity stays at L1. Omit an entry the verifier
countersigned (`--required-entries`) and it says `ledger-fork`; reorder your ledger and the score does not move,
because the window is by countersigned time. Anchor a receipt with a bare timestamp and `--require-anchor` refuses it.

## Pilots

Nothing here has been measured yet. The hypothesis is narrow: *a machine-generated patch that arrives with a
verified VSLA Patch L2 statement is accepted at a higher rate, and no less safely, than an identical unattested
one.* "Merged faster" alone is the wrong headline, so acceptance and time-to-merge are paired with revert
rate and false acceptance on a seeded adversarial set. We are in discussions with pilot partners and keep the
design broad until they have agreed: a partner-hosted pilot on already-triaged bugs against the partner's own
baseline, and a staging pilot on a *private* fork where each upstream is notified through its declared channel
at discovery. Nothing is released outside a maintainer's authoritative channel and the whole pipeline runs on
self-hosted weights. Details in the [paper](paper/vsla.pdf), Section 10.

## Repository layout

```
spec/v1.0/        levels · tracks · families · requirements (VSLA-F/P/V ids) · provenance · verification · threats · trust-rubric · faq
schema/           vsla-provenance-v1.schema.json · description-formats.json (families, description formats, prerequisite facts) · examples/ (signed statements, DSSE receipts, keyring, expectations, ledger, leaves)
src/vsla/        the installable package: verifier.py (reference verifier: RFC 8785 JSON, Merkle, DSSE, rubric v1.3)
tools/            vsla_verify.py (command-line wrapper) · make_examples.py · make_negative.py
paper/            vsla.tex → vsla.pdf (the design paper; figures in img/) · formal/ (the formal treatment) · build-design-paper.sh · build-formal-paper.sh
figures/          build_figures.py · style.py · fig-*.svg · pdf/ (for the paper)
assets/           logo.svg · banner.svg
tests/            the reference verifier against the examples
```

Repository policy files at the root: [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md), [CITATION.cff](CITATION.cff).

Two papers describe VSLA. [paper/vsla.pdf](paper/vsla.pdf) is the design paper; its Appendix O restates the formal
statements. [paper/formal/vsla-formal.pdf](paper/formal/vsla-formal.pdf), by Jim Schwoebel, Hart Montgomery and Erkan
Tairi, is the formal treatment: a syntax, an adversarial model and a theorem per level, with the limits proved as
carefully as the guarantees. [paper/README.md](paper/README.md) says how to build both.

A verifier reports the level with each pillar's level beside it, for example
`Finding L2 (Evidence L2 · Identity L2 · Environment L2, api-served)`, so a reader can see which pillar set the
minimum. `--outcome-log` checks a ledger against the commitments a transparency log holds for the finder's key, and
`--require-commitments` counts only committed entries.

Regenerate everything: `python figures/build_figures.py && python tools/make_examples.py && ./paper/build-design-paper.sh && ./paper/build-formal-paper.sh`.

## What already exists, and what VSLA adds

Every primitive in VSLA is borrowed on purpose. Signed in-toto statements for AI-produced code are being
standardised now ([in-toto AI code-generation predicate proposal](https://github.com/in-toto/attestation/issues/604),
[attest](https://github.com/Parth2412/attest)); Merkle-logged, DSSE-signed agent runs exist
([Agent Flight Recorder](https://arxiv.org/abs/2609.01931), [NovaFabric](https://arxiv.org/abs/2609.12582),
[VCT](https://www.mdpi.com/2079-9292/15/21/5022)); a TEE architecture for attested model runs, with a consistency-proofed log recommended for its output, is
proposed ([grant-evaluation paper](https://arxiv.org/abs/2604.25200)); agent reputation ledgers are proposed
([AgentReputation](https://arxiv.org/abs/2605.00073), [Zer0n](https://arxiv.org/abs/2601.07019)); and a
SLSA-style tiering has been applied to [agent skill packages](https://arxiv.org/abs/2603.00195). The "AI slop"
problem is documented from the maintainer's side ([HeroDevs](https://www.herodevs.com/blog-posts/the-security-slop-slavine-why-ai-cant-replace-domain-expertise),
[survey with a Slop-Score](https://arxiv.org/abs/2608.25667)).

What we did not find, and what VSLA adds: graded levels for the *disclosure* itself with separate Finding and
Patch tracks; reproduction **executed by code** and **re-executed by the receiver** as the rule that separates
the levels; a model bill of materials in every disclosure; the platform receipt as the countersignature that
settles who knew what, when, to the extent the log it is anchored in says so; and a ledger countersigned by the
party that paid to check the report and counted only by readers who pinned that party, which is what lets it
replace a bounty without becoming a forgeable credential. Section 2 of the paper is the full comparison,
including the limits VSLA inherits (attestation is not correctness; reputation has a cold start and can be gamed).

## Install

Releases are published on the [GitHub releases page](https://github.com/AAI-Society/vsla/releases). Each release has the wheel and source archive, the schema, examples and negative vectors, the specification, both papers and a `SHA256SUMS` file. Install the verifier from a release wheel:

```bash
pip install https://github.com/AAI-Society/vsla/releases/download/v1.0.0/vsla-1.0.0-py3-none-any.whl
vsla-verify statement.dsse.json --keyring keyring.json
```

In Python: `from vsla import verify, Keyring`. From a checkout, `pip install -e ".[dev]"`; `python tools/vsla_verify.py` still works.

### Producing a statement

`vsla.build` is the producer side. A `Transcript` records the run (every model turn, tool call and the verification step, as digests); a `Disclosure` takes the report, the model bill of materials, the harness and the transcript, derives the reproduction section from the transcript's verify leaf (so the statement and its transcript cannot disagree about the command, the exit status or the output), checks the result against the predicate schema and signs it.

```python
from vsla.build import Transcript, Disclosure, digest

t = Transcript(harness, sandbox)                       # leaf 0 measures the harness and the sandbox
t.turn("hunter", "model-name", system=sys_prompt, user=prompt, output=reply)
t.tool("reproducer", "run", input=command, output=stdout, exit=1)
t.verify(command, exit=1, security_failure=True, output=stdout)
envelope = Disclosure(report=report, repo=url, commit=sha, tree_sha256=tree, identity="agent:x", operator="example.org",
                      harness=harness, authorization=auth, transcript=t, mbom=mbom, test_path=path, test_body=body,
                      sandbox=sandbox, started_at=t0, finished_at=t1).sign("finder:agent:x", private_key)
```

A disclosure claims level 1 unless told otherwise. Level 2 and level 3 are not something a finder gives itself: pass the `channel`, `history` or `environment` that a platform, a ledger or an attested environment supplied, and a verifier decides what the claim was worth. Both tracks are supported (`track="patch"` with `patch_section(...)`), and `profile="embargoed"` replaces the command and test path with digests. From a shell: `vsla-build run.json --keys keys.json --key-id finder:agent:x --out statement.dsse.json --leaves-out leaves.json`, where `run.json` holds the same fields plus the transcript as an `events` list.

### gRPC service and SDK

`pip install "vsla[grpc]"` adds a gRPC service, `vsla-serve`, and a Python client, `vsla.client.Client`. The service is defined in [proto/vsla/v1/vsla.proto](proto/vsla/v1/vsla.proto); a client in any other language is generated from that file. It offers seven operations: public keys, transcript root, inclusion proof, statement building (schema-checked, canonical), signing, verification and trust score. A finder builds and signs a statement through it, and a receiving platform verifies one through it, without implementing the format.

```bash
vsla-serve --keys keys.json --init-key finder:agent:researcher-1   # creates the keystore (mode 600) and prints the public keyring
vsla-serve --keys keys.json                                        # listens on 127.0.0.1:50051
```

```python
from vsla.client import Client
with Client("127.0.0.1:50051") as c:
    built = c.build_statement(subject, predicate)
    envelope = c.sign(built.statement, ["finder:agent:researcher-1"])
    result = c.verify(envelope, keyring, report=report, leaves=leaves)
    print(result.summary)
```

The service holds signing keys and never accepts one. It signs only with `finder:` keys, only a statement whose `finder.publicKey` is that key's public key, and only a predicate that passes the schema. It refuses a plaintext listener beyond loopback; use `--tls-cert` and `--tls-key` to serve a network. It does not build receipts or ledger entries: those are signed by a platform and a maintainer with keys this service does not hold.

## Status and releases

The specification is v1.0, revision 5 (December 2026). The Python package `vsla` is version 1.0.0; the
changes between revisions are in [CHANGELOG.md](CHANGELOG.md), the requirements a verifier or platform must meet
are in [spec/v1.0/conformance.md](spec/v1.0/conformance.md), and how changes are proposed and accepted is in
[CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md). Vulnerabilities in a system built on VSLA
are reported under [SECURITY.md](SECURITY.md). To cite this work, use [CITATION.cff](CITATION.cff).

## Review history and limits

This is v1.0, revision 5. Two adversarial reviews of the first draft (from the standpoint of a principal security engineer and of a
threat-intelligence researcher) found the reference verifier
granting levels it had not checked in six places, a rubric that two colluding keys passed on day zero, a threat
table that said "defeated" where only "mitigated" or "recorded" was true, an L3 story that pinned the enclave
key backwards and did not match how confidential-VM measurements work, and a staging pilot that was the
inverse of coordinated disclosure. A second-round review of the second draft probed the artefacts and found ten
more: a finder-signed receipt reaching L2, borrowed and cross-track ledgers, a finder-ordered window, the
platform's own ledger entries never enforced, a forgeable runner report, an import-only coverage check, scope
parsing gaps, a two-operator quote one root co-signed twice, canonical form never enforced, and anchoring claimed but
never checked. A third round, from the standpoint of a transparency-log maintainer and again of the threat-intelligence
researcher, found the specification undecided on who owns the ledger's index and which clock governs validity, with
honest finders forking as a result, key rotation specified but unimplemented, a timestamp read as log inclusion, and
three read surfaces leaking embargoed cases. All of that is changed and pinned by tests: every attack the
reviews demonstrated is pinned by a regression test in [`tests/`](tests), listed in [the verification chapter](spec/v1.0/verification.md). The
Environment pillar's L3 adapters remain an interface with a reference signed-quote implementation; real
SEV-SNP, TDX and Nitro quote verification are not claimed as done. Receipt anchoring has two forms, log inclusion (signed checkpoint plus inclusion
proof, which the verifier requires) and a signed timestamp (accepted only by explicit policy); Rekor and SCITT
adapters that map their proofs onto the inclusion form are not implemented. Expect the rubric to be versioned again once the pilots produce data.

## Provenance

This repository was donated by Quome, Inc. to the [Advanced AI Society](https://advancedaisociety.org), which now maintains it.

## License

The specification, paper and figures are licensed [CC BY 4.0](LICENSE-SPEC); the schema, tools and tests are
licensed [Apache 2.0](LICENSE). A framework meant for other people's intakes has to be free to adopt.
Copyright (c) 2026 Quome, Inc.
