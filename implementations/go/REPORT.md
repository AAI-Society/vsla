# REPORT: second implementation of the VSLA verifier role (Go)

Written from spec/v1.0, schema/ and the shipped examples and vectors only. Nothing outside the working directory was read.

## Build and run

```
cd go
go build -o vslaverify .          # needs Go 1.20+; first build fetches github.com/santhosh-tekuri/jsonschema/v5
go test .                          # 47 unit tests
./run_examples.sh                  # the 6 examples, claimed vs verified, at 2026-10-30T14:00:00Z
./run_negative.sh                  # the 20 vectors against schema/negative/vectors.json
./vslaverify ENVELOPE --keyring FILE [--expectations F] [--report F] [--leaves F] [--receipt F] [--reexec F]
             [--ledger F] [--intake URL] [--platform-key KEYID] [--require-anchor] [--require-leaves] [--now RFC3339] [--pretty]
```

Extra policy options (spec-named knobs, not in the task's CLI line): `--accept-timestamp-anchor`, `--require-isolation CLASS`, `--required-entries FILE`, `--outcome-log FILE`, `--require-commitments`, `--last-ledger ROOT:COUNT`, `--no-quote-verifier`, `--skew SECONDS` (default 600), `--schema FILE`. Output is one JSON object: `claimed`, `verified`, `track`, `levels`, `pillars` (each with `level`, `failed`, `checks[]` of `id/level/ok/detail/kind`), plus `summary` (the VSLA-V-9 line) and `tEval`.

Files: `jcs.go` (strict parser, RFC 8785), `merkle.go` (RFC 6962), `dsse.go`, `schema.go` (embedded copy of the schema in `schemadata/`, checked equal to `schema/` by a test), `verify.go` (E1-E8, N1-N3, I5, pillar and level logic), `identity.go` (receipt, anchor, t_eval, ledger, I1-I4, outcome log), `rubric.go` (trust score), `main.go` (CLI and negative-vector runner).

## Examples (all inputs of schema/examples/README.md, --require-anchor, instant 2026-10-30T14:00:00Z)

| Example | Claimed | Verified | Pillars (E / I / N) |
|---|---|---|---|
| finding-l1 | 1 | 1 | 2 / 1 / 2 |
| finding-l2 | 2 | 2 | 2 / 2 / 2 |
| finding-l3 | 3 | 3 | 3 / 3 / 3 |
| patch-l1 | 1 | 1 | 2 / 1 / 2 |
| patch-l2 | 2 | 2 | 2 / 2 / 2 |
| patch-l3 | 3 | 3 | 3 / 3 / 3 |

Every example verifies at its claimed level. The same results hold with `--outcome-log` added (second column of run_examples.sh) and with the clock left at the current time. All of this depends on two assumptions I could not take from the text: the clock skew (G1: 600 s; the examples need at least 360 s) and the signed-quote body encoding (G2: found by testing candidate encodings against the example signature, because the spec does not state it). Without G2 the L3 examples cannot be verified at all.

## Negative vectors (verified level; `expect.fails` must be among the failed checks)

Run with `--require-anchor` on (the base receipts carry log-inclusion anchors; the .inputs.json files do not name this policy).

| Vector | Expected verified | Expected failed (subset) | Actual verified | Actual failed checks | Result |
|---|---|---|---|---|---|
| NV-01 | 0 | E6 | 0 | E5 E6 I2 I3 I4 I5 N3 | pass |
| NV-02 | 0 | E6 | 0 | E1 E6 I2 I3 I4 I5 N3 | pass |
| NV-03 | 0 | E3 | 0 | E3 I2 I3 I4 I5 N3 | pass |
| NV-04 | 0 | E1 | 0 | E1 I2 I3 I4 I5 N3 | pass |
| NV-05 | 0 | E4 | 0 | E4 I2 I3 I4 I5 N3 | pass |
| NV-06 | 0 | E4 N1 | 0 | E1 E4 I2 I3 I4 I5 N1 N3 | pass |
| NV-07 | 0 | I1 | 0 | E1 I1 I2 I3 I4 I5 N3 | pass |
| NV-08 | 0 | I1 | 0 | E1 I1 I2 I3 I4 I5 N3 | pass |
| NV-09 | 0 | E2 | 0 | E2 I1 I2 I3 I4 I5 N3 | pass |
| NV-10 | 0 | E2 | 0 | E2 I2 I3 I4 I5 N3 | pass |
| NV-11 | 0 | E6 | 0 | E6 I2 I3 I4 I5 N3 | pass |
| NV-12 | 0 | E5 | 0 | E5 I2 I3 I4 I5 N3 | pass (see G11) |
| NV-13 | 1 | I4 | 1 | I4 I5 N3 | pass |
| NV-14 | 1 | I4 | 1 | I4 I5 N3 | pass |
| NV-15 | 1 | N2 | 1 | I5 N2 N3 | pass |
| NV-16 | 1 | I2 | 1 | I2 I5 N3 | pass |
| NV-17 | 1 | E7 | 1 | E7 I3 I5 N3 | pass |
| NV-18 | 2 | N3 I5 | 2 | I5 N3 | pass |
| NV-19 | 2 | N3 | 2 | I5 N3 | pass |
| NV-20 | 1 | I4 | 1 | I4 I5 N3 | pass |

20 of 20 pass. Caveats: NV-12's shipped edit hits leaf 6, which is a turn leaf (the verify leaf is 7), so it passes because the Merkle root changes, not because a verify leaf disagrees (G11; the described check is covered by a unit test). NV-06 and NV-07/08 also fail E1 because deleting a required field breaks the schema; the descriptors allow this. Nothing was tuned to make a vector pass; the one change made while running was a bug of mine (version strings contain dots and were split as a path).

## Tests

47 Go tests (`go test .`): RFC 8785 sample, number formatting, UTF-16 key order, strict-parser rejections (duplicate keys, lone surrogates, depth, size); Merkle roots against the CT RFC 6962 vectors, promotion-equals-recursion for 1..70 leaves, inclusion proofs for every leaf of trees up to 40 (tamper, wrong index, flipped side, truncated, extended); DSSE PAE, signature failures, junk signature not vetoing, keyring windows; trust score (spec worked example 0.880, the shipped ledger 0.8799, recency curve values quoted in the rubric, disqualification, neutrals, window by countersigned time, vouches); verifier-level tests with synthetic signed statements for E1, E2, E3, E5, I1 (revoke, successor), I2/I3 (receipt signer, digest, channel, times, anchor forms, key window at t_eval), I4 (floors, binding to key/track/countersigner, fork, history.root), outcome-log commitments (V-8), E7, E8, N2, N3 mutations, and malformed inputs (no panic, all 16 checks reported).

## Requirement ids not implemented or only partly implemented

A verifier checks artefacts; finder and platform requirements are processes. Listed by what is missing in this verifier.

- Not implemented: VSLA-F-21 (`mbom.components` and `load` leaves are not checked beyond the schema), VSLA-F-23 (`reproduction.requires` not read beyond the schema; evaluating it is the platform's), VSLA-F-7 and VSLA-F-12 (finder behaviour, no artefact), VSLA-P-19 (static checks of a structured description), VSLA-P-17 (per-operator record of a platform), VSLA-P-1, P-3, P-5, P-6, P-7, P-11, P-12, P-13 (platform duties: audit log, issuing receipts, publishing policy, countersigning, rate limits, sandbox, admission, confidentiality).
- Partly implemented: VSLA-F-2 (tree digest and the embargoed `repo:sha256:` name not checked), F-3 (a digest-of-the-name weight digest is not detected; completeness cannot be), F-4 (leaves optional; one leaf per turn not checkable; sealed bodies and HPKE not implemented), F-5 (the flag is read; no classifier over a runner report), F-6 and F-18 (scope is read from statement and receipt; not recomputed from a diff; `filesTouchedDigest` and `requiresDigest` not recomputed), F-10 (only compared with `--intake`; no `SECURITY.md`/`security.txt` discovery), F-14 (cannot tell measured from copied), F-15 (only `signed-quote` and `two-operator` adapters; `sev-snp`, `tdx`, `nitro` fail N3), F-17 (base-model scan digest not checked), F-22 (schema and report digest; the `vulnspec` binding rules and digests are not implemented), VSLA-P-2, P-4, P-10, P-14, P-15, P-16, P-18 (only their verifier-side consequences: receipt fields, review rules, ledger consistency against `--last-ledger` and `--required-entries` with no stored state, retraction, anchors, commitments), P-8 (quote and allowlist checks yes; platform process no), VSLA-V-4 (no sandbox: `--reexec` takes the verifier's own result as data), VSLA-V-9 (description suffix is `checked` only for format `report`), VSLA-V-10 (family and format read; other formats unchecked, nothing fetched).
- Implemented (verifier role): VSLA-V-1, V-2, V-3, V-5, V-6, V-7, V-8; finder-side requirements F-1, F-8, F-9, F-11, F-13, F-16, F-19, F-20 as far as they leave an artefact.

## Gaps

28 gaps, in `GAPS.md` (G1 to G28). The two that decide results are G1 (skew value) and G2 (quote body encoding).
