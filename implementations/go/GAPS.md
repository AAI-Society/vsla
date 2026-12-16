# GAPS

Gaps found while implementing the verifier role from the specification alone. Each entry gives the spec location, what is unclear, what I assumed, which results depend on it and a suggested wording fix. 28 gaps.

## Status

The specification now answers every gap below. The answer is in [verification.md, Conventions](../../spec/v1.0/verification.md) or in provenance.md
(PAE, the log signatures, the proof labels, the quote body). Where the two verifiers read a gap differently, the Python verifier or the
Go verifier was changed to the text: the Python verifier now checks I1 by the public key, requires an intake for I2, requires `seq` to equal
the leaf index, binds the patch diff to `subject[2]`, requires the re-execution's `testDigest`, takes `t_eval` only from a receipt whose
signature verifies, and refuses a payload nested deeper than 64 levels; the Go verifier now reads the keyring format of the reference
(`public`, `validFrom`, `revokedAt`), requires the exact enclave key id, takes the first verify leaf and judges the floors on the rounded score and age.

Two gaps are closed in the text but not in the code: **G23** (the `vulnspec` binding rules and a description input are not implemented in either
verifier) and **G26** (the file interface for the verifier's own re-execution is defined; neither verifier runs a sandbox). The entries
below are the gaps as the Go implementation found them; they are kept as written.

## G1. verification.md (Procedure, E3, I3), requirements.md V-7: the clock skew

- **Unclear:** "now + skew" is used three times (`finishedAt` not ahead of the clock, `receivedAt <= now + skew`, `integratedTime <= now + skew`) and the skew is never given a value.
- **Assumed:** default 600 s (`--skew SECONDS` overrides). The shipped examples force a floor: at the prescribed instant 14:00:00Z the statements finish at 14:04 and the anchors integrate at 14:06, so a skew under 360 s fails every L2/L3 example and a skew under 240 s fails the L1 ones too.
- **Results that depend on it:** all 6 examples at the fixed instant; the I3 and E3 checks of every L2/L3 vector.
- **Suggested fix:** state the skew and its unit, and choose it above 6 minutes or move the examples' evaluation instant past 14:06.

## G2. provenance.md "Environment and quote", verification.md N3: the signed-quote body encoding

- **Unclear:** the quote body is "the canonical JSON {type, measurement, measures, enclaveKey, harness, weights, sandbox}", but the encoding of each member (object or string; `ed25519:` prefix or bare hex; `weights` as list, map or digest objects; sorted or statement order) and the signed message (raw canonical bytes, PAE or a hash) are not stated.
- **Assumed:** found by trying candidate encodings against the signature in finding-l3 (9 408 combinations of member encodings, signed message and pinned key; exactly one verified). `measurement` is the statement's `{algorithm,value}` object; `harness` and `sandbox` are the bare sha256 hex strings; `weights` is the sorted list of the MBOM weight sha256 hex strings; `enclaveKey` is the bare hex without `ed25519:`; `measures` is sorted; the Ed25519 signature is over the canonical bytes themselves (no PAE). This is a derived reading, not a stated one; a second implementer could not have written it from the text. The `two-operator` adapter reuses the same body and is untested (no data).
- **Results that depend on it:** finding-l3, patch-l3, NV-18, NV-19 (N3, I5).
- **Suggested fix:** print the body for one example in provenance.md and state the message that is signed. The spec says every adapter "derives one encoding" but does not give it.

## G3. provenance.md "Receipt" (anchor): what the log key signs

- **Unclear:** "signed by the pinned `log:<name>` key with payload type X" does not say that DSSE PAE is applied.
- **Assumed:** PAE(payloadType, canonical body) with body {log, treeSize, rootHash, integratedTime} for a checkpoint and {log, entryId, integratedTime, receipt} for a timestamp. The checkpoint reading verifies on the shipped receipts and on the outcome log. The signed-timestamp form has no shipped example, so that reading is untested against any shipped data.
- **Results that depend on it:** every anchored receipt; the outcome log.
- **Suggested fix:** state "signature over PAE(payloadType, canonical body)" and list the body members.

## G4. provenance.md "Receipt" (anchor), schema anchor.inclusionProof: L and R labels

- **Unclear:** the meaning of the `"L"`/`"R"` labels is not defined.
- **Assumed:** `"L"` means the sibling hash is on the left (hash(0x01, sibling, current)). The labels must also agree with `leafIndex` and `treeSize` (RFC 9162 path rule); an inconsistent label fails the anchor. Matches the shipped receipts.
- **Results that depend on it:** all anchored receipts.
- **Suggested fix:** define the labels.

## G5. provenance.md Trust ledger, requirements.md P-18, schema outcomeLogView: outcome log encoding and extra options

- **Unclear:** the leaf bytes of the outcome log tree and what its checkpoint covers are not stated.
- **Assumed:** leaf = canonical JSON of the leaf object `{finder, track, entry, integratedTime}`; `finder` = sha256 of the finder key string (`ed25519:<hex>`), `entry` = sha256 of the canonical countersigned envelope; checkpoint as in G3. Verified against schema/examples/outcome-log.json. The options `--outcome-log`, `--require-commitments`, `--required-entries`, `--last-ledger`, `--accept-timestamp-anchor`, `--require-isolation` are not in the task's CLI line; I added them because the spec names these policy knobs.
- **Results that depend on it:** outcome-log behaviour (V-8) only; the task-CLI results do not use it. run_examples.sh prints a second column with it.
- **Suggested fix:** state the leaf encoding in provenance.md and the option names in verification.md.

## G6. verification.md Procedure, provenance.md Envelope: keyring format and validity windows

- **Unclear:** the "pinned keyring ... with validity windows" has no file format; the shipped keyrings are `{keyid: "ed25519:<hex>"}` with no windows.
- **Assumed:** a value may be a string or `{key, notBefore, notAfter}` (RFC 3339), judged at `t_eval`. No shipped data has a window, so only my unit tests exercise it.
- **Results that depend on it:** I1, the I3 platform key, weight attestations, log keys, countersigners (unit tests only).
- **Suggested fix:** specify the keyring schema.

## G7. provenance.md Envelope: PAE is not defined

- **Unclear:** "Ed25519 over PAE(payloadType, payload)" without defining PAE.
- **Assumed:** standard DSSE v1 PAE (`DSSEv1 SP len(type) SP type SP len(payload) SP payload`, payload = decoded bytes, decimal ASCII lengths). Every shipped signature verifies under it.
- **Results that depend on it:** all signatures.
- **Suggested fix:** cite the DSSE definition or include it.

## G8. verification.md E3: which time orderings

- **Unclear:** "timestamps and reproduction times are ordered" does not say which orderings.
- **Assumed:** timestamps.startedAt <= reproduction.startedAt <= reproduction.finishedAt <= timestamps.finishedAt, and timestamps.finishedAt <= now + skew (the verifier clock, not t_eval).
- **Results that depend on it:** E3 of every example (all satisfy it); no vector tests it.
- **Suggested fix:** list the required orderings.

## G9. verification.md E3, provenance.md Subject: subject[2] on the Patch track

- **Unclear:** Patch statements carry `subject[2]` = diff digest, but E3 does not say to compare it with `patch.diffDigest`.
- **Assumed:** added to E3 as a structural binding on the Patch track.
- **Results that depend on it:** patch-* examples (satisfy it).
- **Suggested fix:** add the rule to E3 or say it is not checked.

## G10. verification.md E5, provenance.md Transcript: embargoed command, seq, which verify leaf

- **Unclear:** how an embargoed `commandDigest` is compared with a `verify` leaf (the shipped leaves hold the command in plaintext even for the embargoed finding-l2), whether `seq` must equal the leaf index, and which `verify` leaf is meant when several exist.
- **Assumed:** the leaf agrees if its `command` equals `command`, or hashes (sha256 of the UTF-8 string) to `commandDigest`, or its own `commandDigest` matches. Any `verify` leaf whose exit, securityFailure and output digest agree suffices. `seq` must equal the index. Leaf 0 must be `measure`; `leafCount` must equal the number of leaves.
- **Results that depend on it:** finding-l2 (embargoed), all E5 results.
- **Suggested fix:** state the embargoed comparison and the `seq` rule.

## G11. schema/examples/README.md, negative vector NV-12: stale leaf index

- **Unclear:** the README says "leaf 6 verifies"; in leaves.json the verify leaf is index 7 (a `load` leaf was added at 1). NV-12's edit `6.exit = 0` therefore hits a `turn` leaf, so the vector fails E5 because the Merkle root changes, not because a verify leaf disagrees with the reproduction section.
- **Assumed:** followed the data. NV-12 passes for the reason "root differs". The check the title describes is implemented and covered by `TestE5VerifyLeafMustAgreeWithReproductionSection`.
- **Results that depend on it:** NV-12 (passes for a different reason than its title).
- **Suggested fix:** fix the index (7) in the README and in the NV-12 descriptor or generator.

## G12. verification.md E7: which test, and how sources combine

- **Unclear:** E7 lists the conditions per track but does not say the re-executed test must be the finder's test, nor how the verifier's own record and the receipt interact.
- **Assumed:** `testDigest` must be present and equal to `reproduction.test.digest`; `revision` must equal the `subject[1]` commit; the own re-execution (`--reexec`, unsigned, taken as the verifier's own) and a verified receipt are alternative sources, either suffices.
- **Results that depend on it:** E7 of all L2/L3 examples (all carry a testDigest).
- **Suggested fix:** state whether `testDigest` must match and how sources combine.

## G13. verification.md E8, requirements.md P-10: family table and "unattested"

- **Unclear:** "derives each family from provider and model name against its own table": no table is given; "unattested" is not defined.
- **Assumed:** own table (model-name substrings claude, gpt, gemini, gemma, llama, mistral/mixtral, qwen, deepseek, grok, command-r, phi, then provider). A reviewer counts only if neither its label nor its derived family is declared by the MBOM (labels and derived families, lowercased). The needed reviewers must have distinct derived families (label if underivable). "Unattested" = an MBOM model with no provider attestation that verifies. The statement's own `patch.scope: mixed` also fails E8 (F-18), besides the receipt's computed scope.
- **Results that depend on it:** patch-l2, patch-l3 (pass); the E8 unit tests.
- **Suggested fix:** publish a reference family table or define the matching rule.

## G14. verification.md (Evidence paragraph), V-9: Evidence at L3 and E8 on the Finding track

- **Unclear:** "Evidence has no check of its own at L3, so its reported level never runs ahead of the Environment pillar's"; E8 is "L2 (Patch)" and has no Finding-track definition.
- **Assumed:** Evidence level = highest l with all its checks <= l passing; reaching 3 (vacuously) only if Environment is also 3, otherwise reported as 2. On the Finding track E8 is reported ok with detail "not applicable".
- **Results that depend on it:** pillar levels in every L3 example and NV-18/19 (the verified level is unaffected).
- **Suggested fix:** state the rule and E8's status on the Finding track.

## G15. verification.md V-7, provenance.md Receipt: which receipts may set t_eval

- **Unclear:** t_eval is "the receipt's receivedAt" when the anchor does not verify, but not whether a receipt that fails its signature may still set the time.
- **Assumed:** `receivedAt` is used only if the receipt's signature verified under the pinned platform key; otherwise the verifier clock. A verified anchor sets t_eval even if other I3 conditions fail.
- **Results that depend on it:** receipt-bearing vectors; unit tests.
- **Suggested fix:** say which receipts may set t_eval.

## G16. verification.md I2, task CLI: --intake and --platform-key semantics

- **Unclear:** behaviour when `--intake` is absent; what `--platform-key` restricts.
- **Assumed:** no `--intake` means I2 fails (nothing external to compare). `--platform-key KEYID` restricts which pinned `platform:` key may satisfy I2/I3; without it any pinned platform key equal to `channel.intakeKey` does.
- **Results that depend on it:** NV-16; L1 examples are unaffected.
- **Suggested fix:** define the absent-input behaviour.

## G17. verification.md I1, requirements.md F-20: revocation without a ledger

- **Unclear:** revocation lives in the ledger, but the ledger is an I4 input; I1 has no stated behaviour when no ledger is supplied.
- **Assumed:** without a ledger no revocation is visible and I1 does not fail on that account. A revoke counts when signed by the pinned `operator:` key it names, its `at` is not after t_eval, and its `finder` is the statement key or a predecessor from a verified successor entry.
- **Results that depend on it:** unit tests only (no shipped revoke or successor entry).
- **Suggested fix:** say whether a missing ledger weakens I1.

## G18. verification.md I4, trust-rubric.md: open rubric details

- **Unclear:** which roles are countersigners; whether a countersigner key window is judged at t_eval or at the entry's `at`; how a future-dated entry ages; whether a schema-invalid entry is dropped or fails I4; what the "entries" floor counts.
- **Assumed:** roles `platform:` and `maintainer:`; windows at t_eval; negative age clamped to 0; a non-canonical or schema-invalid ledger entry fails I4 (V-3: malformed input); floors compared unrounded; `l2_min_entries` counts `n` (window); `m` = distinct names after the colon; age over all counted chain entries (rubric text). A statement with no `history` section fails I4 even with a ledger.
- **Results that depend on it:** I4 of all L2/L3 examples (score 0.8799 reproduced to four places), NV-13, NV-14, NV-20.
- **Suggested fix:** state these choices in the rubric.

## G19. verification.md I4, requirements.md P-14: formats of the receiver's stored state

- **Unclear:** the "last ledger root and count this receiver saw" and the "entries this verifier countersigned" are inputs with no file format; a root mismatch against `history.root` is not said to be a fork.
- **Assumed:** `--last-ledger ROOT:COUNT`; `--required-entries FILE` (JSON array of DSSE entries compared by canonical bytes at any position). A mismatch with `history.root` alone is a plain I4 failure; `ledger-fork` is named only for prefix and omission cases (as in the text).
- **Results that depend on it:** unit tests only.
- **Suggested fix:** define the formats; say whether a root mismatch is a fork.

## G20. verification.md N2: what a weight attestation is bound to

- **Unclear:** whether the attestation's `model` field must equal the MBOM model name, and whether the keyid must match the model's provider.
- **Assumed:** only digest equality and a valid signature under any pinned `provider:` key are checked.
- **Results that depend on it:** N2 of the examples (attestations pass).
- **Suggested fix:** say whether `model` and the provider name are bound.

## G21. verification.md N3, expectations.json: allowlist entry shape

- **Unclear:** the allowlist entry format beyond the example `{type, value, harness}` and "may name a co-signer set".
- **Assumed:** an entry matches when type, measurement value and harness digest are equal; if it has `coSigners` the set must equal the statement's. For `two-operator` the co-signers may be written with or without the `root:` prefix; the quote is `;`-joined signatures, each over the G2 body.
- **Results that depend on it:** finding-l3, patch-l3, NV-19.
- **Suggested fix:** document the entry shape and the two-operator encoding.

## G22. verification.md "What the reference verifier implements" vs N3: hardware types

- **Unclear:** for `sev-snp`, `tdx`, `nitro` the spec says a statement "verifies at L2 in this verifier" while N3 says a missing adapter fails N3.
- **Assumed:** N3 fails (and I5 with it), so the Environment pillar and the verified level are capped at L2. Both statements agree under this reading.
- **Results that depend on it:** no shipped data (unit test only).
- **Suggested fix:** none beyond noting that both statements agree.

## G23. requirements.md V-10, families.md: explicit description of format report, and checked/unchecked

- **Unclear:** how a statement naming `description.format = "report"` is checked and what `checked` means in the V-9 line.
- **Assumed:** `report`: `record.sha256` must equal the report digest when a report is supplied (`checked`); any other format: structural half only, E3 passes without comparing digests, the summary says `unchecked`. There is no `--description` input in the CLI, so a non-report description is always `unchecked`. The `vulnspec` binding rules are not implemented.
- **Results that depend on it:** no shipped data carries `description`.
- **Suggested fix:** add a CLI input for the description.

## G24. provenance.md Canonical JSON: parser limits

- **Unclear:** "nests deeper than the parser allows" has no number; whether raw invalid UTF-8 is also refused.
- **Assumed:** depth limit 64, size limit 4 MiB, invalid UTF-8 and lone surrogate escapes rejected, duplicate keys rejected at any depth, numbers parsed as IEEE-754 doubles and re-serialised per ES6 (so `1.0` and `1e2` are non-canonical).
- **Results that depend on it:** E1 and the canonical checks of I3/I4.
- **Suggested fix:** state the depth.

## G25. verification.md "Recording the result", task CLI: result shape

- **Unclear:** the spec's record has `pillars.*.{level, failed, checks}`; the task line adds `claimed`, `verified`, `track`, `levels`.
- **Assumed:** pillar keys `evidence`, `identity`, `environment`; `failed` = first failing check id or null; each pillar lists all its checks; two extra keys, `summary` (the V-9 line) and `tEval`. Check kinds are those of the tables (E3 is external although part of it is structural, as the table says).
- **Results that depend on it:** output shape only.
- **Suggested fix:** fix the record format in the spec.

## G26. requirements.md V-4, verification.md Procedure: own re-execution

- **Unclear:** "the code at subject[1] and a sandbox": a verifier SHOULD re-execute itself, but no interface is given.
- **Assumed:** no sandbox is implemented; `--reexec FILE` takes the verifier's own re-execution result as data, as the examples do.
- **Results that depend on it:** E7 via `--reexec`.
- **Suggested fix:** define the own-re-execution record, or say the file is the interface.

## G27. requirements.md F-3, F-4, F-5, F-18: finder obligations a verifier cannot check

- **Unclear:** a weight digest that is the digest of the model name; one leaf per turn; classifier correctness; `scope` computed from a diff are not machine-checkable from the statement.
- **Assumed:** not checked (see REPORT.md).
- **Results that depend on it:** none.
- **Suggested fix:** state which finder requirements a verifier is expected to check.

## G28. schema, requirements.md F-16 / I5: the enclave keyid suffix

- **Unclear:** the suffix of `enclave:signed-quote:<measurement prefix>` is not tied to anything.
- **Assumed:** any `enclave:`-role signature that verifies under the quote-derived key counts; the suffix is ignored.
- **Results that depend on it:** I5 of the L3 examples.
- **Suggested fix:** say whether the suffix is checked.
