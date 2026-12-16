# Changelog

All notable changes to the specification, schema, reference verifier and package are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The package `vsla` has had one version, 1.0.0; the specification has had five revisions of v1.0, listed below. Dates for revisions 3 and 4 are not recorded in the repository.

## [Unreleased]

## [Package 1.1.1] - 2026-12-16

The papers and documents change; the package code and the specification are the same as in 1.1.0.

- The design paper has 18 authors: Tricia Wang is added as last author, Ken Huang is third author, and Ravindra Annam, Martin G. Frasch, Angel Saad Gomez, Joel Hillier, Tricia Wang and Ken Huang have affiliations. Manish Bhatt is listed under Advanced AI Society. The conflict-of-interest statement declares Joel Hillier's role at Certisyn, Inc. `CITATION.cff` and the formal paper's citation of the design paper match. The PDFs are rebuilt.

- "Modelled" is spelled "modeled" in both papers, `GOVERNANCE.md` and the threats figure.

- Both papers describe the producer library, the gRPC service and SDK, the Go verifier and the 28 specification corrections; the design paper's test counts and conformance status are current (105 test functions, 133 cases; two verifiers, neither independent). The PDFs are rebuilt.

- `README.md` has a "What ships" table of the components in this repository.

## [Package 1.1.0] - 2026-12-16

Specification v1.0 revision 5 gains the Conventions section in verification.md and the signing details in provenance.md; the revision number is unchanged. New in the package: the producer library and `vsla-build`, the gRPC service and Python SDK (extra `grpc`), and the Go verifier in `implementations/go`.

### Added
- A second implementation of the verifier role, in Go, in `implementations/go/`, written from the specification, the schema and the shipped examples and vectors without reading the Python reference. All 6 examples verify at their claimed level, 20 of 20 negative vectors match, and `tools/differential.py` shows the verified level agreeing with the reference on all 26 inputs. It found 28 specification gaps ([GAPS.md](implementations/go/GAPS.md)); CI runs it.
- The producer library `vsla.build` (`Transcript`, `Disclosure`, `patch_section`) and the `vsla-build` command: record a run, derive the reproduction section from the transcript, check the predicate schema and sign, for both tracks and both profiles. `vsla.keystore.Keystore` moves out of `vsla.service` so the producer needs no gRPC. 11 tests in `tests/test_build.py`.
- A gRPC service and SDK: `proto/vsla/v1/vsla.proto`, the `vsla-serve` command, generated Python stubs in `src/vsla/v1/`, `vsla.service` and the `vsla.client.Client` SDK, behind the `grpc` extra. Operations: public keys, transcript root, inclusion proof, statement building, signing, verification and trust score. 12 tests in `tests/test_service.py`, including a parity test against the reference verifier.
- Threats T27 and T28 in the threat table ([spec/v1.0/threats.md](spec/v1.0/threats.md)).
- Conformance document, [spec/v1.0/conformance.md](spec/v1.0/conformance.md).
- Negative test vectors for the reference verifier.
- Repository policy files: CONTRIBUTING.md, CODE_OF_CONDUCT.md, GOVERNANCE.md, CITATION.cff, this changelog, issue and pull request templates, and a CI workflow.
- Supported-versions table and response steps in SECURITY.md.

### Changed
- The specification answers the 28 gaps the Go verifier found ([verification.md, Conventions](spec/v1.0/verification.md)): keyring format, result record, canonical-JSON limits, `t_eval`, the E3, E5, E7, E8 details, I1, I2 and I4 rules, the outcome-log leaf, the N2 and N3 rules and the enclave key id. The Python verifier now checks I1 by the public key, requires an intake for I2, requires `seq` to equal the leaf index, binds the patch diff to `subject[2]`, requires the re-execution's `testDigest`, takes `t_eval` only from a signed receipt and refuses a payload nested deeper than 64 levels. NV-09 now also expects I1 to fail. 8 tests in `tests/test_conventions.py`.
- Specification wording from the second implementation: the DSSE PAE is defined; the log-inclusion checkpoint and signed-timestamp signatures are over PAE of the canonical body; the Merkle proof labels "L" and "R" are defined; the signed-quote body and its signature are specified byte for byte; the clock skew is 600 seconds; the examples README and negative vector NV-12 name the verify leaf by its real index (7).
- Diagrams are embedded only in `README.md`; `OVERVIEW.md` and the specification files no longer embed any figure or the banner.
- The reference verifier is now cited as `src/vsla/verifier.py` (`vsla-verify`) in the specification, the example commands and the issue template; the test badge reads 75 tests.
- `README.md` is now the banner, a contents table of every document, four short paragraphs and the 17 figures; the former README text, including the install steps, is in `OVERVIEW.md`.
- The reference verifier is an installable package, `vsla` (`src/vsla/verifier.py`), with a `vsla-verify` command; `tools/vsla_verify.py` remains as a wrapper. The predicate schema ships inside the wheel as `vsla_schema`.
- A tag `vX.Y.Z` builds the wheel, sdist, schema, examples, negative vectors, specification and both papers into a draft GitHub release (`.github/workflows/release.yml`).
- The design paper in `paper/vsla.tex` is now the revision-5 design paper (BLUF framing, worked example, conformance section, 28-threat figure, formal appendix); `paper/vsla.docx` and `paper/build_docx.py` are removed and the paper builds with `pdflatex`.
- Spec status no longer says "draft"; spec v1.0 is at revision 5.
- `paper/build-design-paper.sh` and `paper/build-formal-paper.sh` each build one paper.
- `figures/build_figures.py` regenerates the 28-threat figure.
- `CITATION.cff` lists the 17 authors of the design paper.
- Wording of T1, T25 and T14 aligned with the paper.
- Trust rubric: definition of ledger age.
- README title expansion is now "Supply-chain Levels for Machine-to-Machine Vulnerability Disclosure" everywhere, and the badges state spec v1.0 rev 5 and the real test count (52).
- Package description in pyproject.toml uses the same expansion; project URLs, classifiers and keywords added.

## [Spec v1.0 revision 5, package 1.0.0] - 2026-12

### Added
- Named vulnerability families ([families.md](spec/v1.0/families.md)); `software` is the default.
- Optional typed `description` in the predicate, with `subject[0]` restated as the description format's identity digest.
- Registry of description formats ([schema/description-formats.json](schema/description-formats.json)).
- Platform checks of a structured description (VSLA-P-19) in the receipt.
- Reproduction prerequisites (`reproduction.requires`, VSLA-F-23) and a sixth re-execution status, `not-applicable`, on which a `false-positive` cannot rest.

### Compatibility
- Every addition is optional and no level changes. A statement written before revision 5 verifies as before. A verifier holding the earlier schema fails E1 on a statement that uses an addition. The reference verifier does not yet implement a description format other than `report`.

## [Spec v1.0 revision 4] - date not recorded in the repository

Revision after a third review round (from the standpoint of a transparency-log maintainer and a threat-intelligence researcher).

### Added
- Ownership of the ledger index by the finder's operator; platforms check inclusion of their entries, not position, so honest concurrency does not fork.
- A single evaluation instant `t_eval` fixed by the anchor, for every window.
- Two anchor forms (log inclusion and signed timestamp); a required anchor needs log inclusion.
- Implementation of `successor` and `revoke` (key rotation).

### Changed
- The self-reported score is no longer consulted.

### Fixed
- Three read surfaces that leaked embargoed cases.

## [Spec v1.0 revision 3] - date not recorded in the repository

Revision after a second-round review.

### Added
- Binding of the receipt to the platform key the statement names; the receipt is read only after it verifies.
- Binding of ledger entries to the finder key, the track and `seq` order; platform's own entries included in the consistency root.
- Counting of countersigners per operator; distinct two-operator co-signers required.
- Enforcement of canonical payloads; the `signed-anchor` reference form; `require_anchor` and `require_isolation` policy knobs.
- Statements of what the classifier and coverage check do and do not prove.

## [Spec v1.0 revision 2] - 2026-10-31

Revision after two adversarial reviews of the first draft.

### Changed
- The threat table distinguishes defeated, mitigated and recorded.
- A self-reported ledger summary no longer counts.
- The receiver's own classifier, coverage check and review replace the finder's flags at L2.
- Trust rubric v1.3.
- Receipt and ledger entry are DSSE envelopes over RFC 8785 JSON.
- The enclave key is derived from the quote, not pinned; API-served models cap the Environment pillar at L2.

### Added
- Isolation, admission, scope, authorization, profile and key-lifecycle requirements.

## [Spec v1.0 revision 1] - 2026-10-30

- First draft of specification v1.0, with the schema, the reference verifier and the paper.

[Unreleased]: https://github.com/AAI-Society/vsla/compare/HEAD...HEAD
