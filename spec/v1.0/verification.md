# Verification

A statement carries a *claimed* level. A receiver computes a *verified* level, which is what it records on
the case, shows in its interfaces, and feeds into its policy (which lane, how much human review). The verified
level is never higher than the claimed one and can be lower; that is not an error but the point.

Every check is either **external** (it compares the statement against something the finder did not write: a
pinned key, an expectation the receiver obtained independently, or the receiver's own execution) or
**structural** (it checks the statement against itself). Only external checks separate the levels; structural
checks reject malformed statements. A reader of a verification record can tell which is which.

## Procedure

Inputs: the DSSE envelope; the pinned keyring (finder, platform, maintainer, provider, root, operator and log keys
with validity windows); the receiver's **expectations** (harness digests per version; allowlisted measurements);
the platform's receipt, if one exists; the finder's ledger entries; the last ledger root and count this
receiver saw for this finder; the transcript leaves if the policy requires them; the report, or the description when the statement names another format (VSLA-F-22); the code at
`subject[1]` and a sandbox, if the verifier has them; the ledger entries this verifier itself countersigned for the
finder (`required_entries`, each of which must be included in the presented ledger); and the verifier's policy knobs:
whether a receipt must be anchored and whether a `signed-timestamp` can satisfy that (`require_anchor`,
`accept_timestamp_anchor`, VSLA-P-16) and the lowest isolation class it accepts a re-execution from
(`require_isolation`, VSLA-P-11).

Every time-dependent check is judged at one instant, `t_eval` (VSLA-V-7): the anchor's `integratedTime` when the
receipt's anchor verifies, else the receipt's `receivedAt`, else the verifier's clock. A verification is therefore a
function of its inputs: the same anchored statement verifies identically today and in a year.

Every signed payload (statement, receipt, ledger entry, weight attestation, anchor) MUST be byte-canonical RFC 8785
with no duplicate keys; a verifier parses it strictly, so two conforming verifiers cannot read different values from
one signature. A malformed input of any kind is a failed check, never an exception (VSLA-V-3).

There are 16 checks: E1 to E8 (Evidence), I1 to I5 (Identity) and N1 to N3 (Environment).

For each pillar, run the checks in order; the pillar's level is the highest level all of whose checks passed.
The statement's verified level is the minimum across pillars and the claimed level. It is reported with the pillar levels beside it (VSLA-V-9): `Finding L2 (Evidence L2 · Identity L2 · Environment L2, api-served)`. Evidence has no check of its own at L3, so its reported level never runs ahead of the Environment pillar's.

### Evidence

| # | Level | Kind | Check |
|---|---|---|---|
| E1 | L1 | structural | Envelope parses and the payload is byte-canonical with no duplicate keys; `payloadType` is `application/vnd.in-toto+json`; `_type` and `predicateType` are correct; the predicate validates against the schema (which requires `claimedLevel` and `authorization`). |
| E2 | L1 | external | A `finder:` signature verifies under a pinned finder key over `PAE(payloadType, payload)`, and `finder.publicKey` is that key. |
| E3 | L1 | external | `subject[0].digest` equals the identity digest of the accompanying description, by the rule of the format `description` names (absent: the digest of the accompanying report); when the statement carries `description`, `description.record` equals the description's record digest and the format's [binding rules](families.md#vulnspec) between the description and the statement hold (these compare two things the finder wrote, so this part is structural and separates no level); `subject[1]` names a commit; `reproduction.revision` equals it; `timestamps` and `reproduction` times are ordered and `finishedAt` is not ahead of the verifier's clock. Without the report or description, or when the verifier does not implement the named format (VSLA-V-10), the binding and ordering checks still run (structural) and the description is reported `unchecked`. |
| E4 | L1 | structural | `mbom.models` is non-empty, every model has a serving mode, and every self-hosted or TEE model carries a weight digest or `unmeasured: true`. |
| E5 | L1 | structural | If leaves were supplied: the RFC 6962 root equals `transcript.root`, the count equals `leafCount`, leaf 0 is a `measure` leaf, and a `verify` leaf exists whose command (or its digest), exit, classification and output digest equal the `reproduction` section. The finder wrote both the leaves and the section, so this is self-consistency: it rejects an inconsistent statement and separates no level. Without leaves, only the root's presence is checked, and a policy that requires leaves fails the check. |
| E6 | L1 | structural | `reproduction.executor == "code"`; exactly one of `command` (published profile) or `commandDigest` (embargoed profile) is present; on the Finding track `observedExit == expectedExit == 1` and `securityFailure` is true; on the Patch track `applied`, `reproductionPasses` and `suitePasses` are true. This is the finder's own account. |
| E7 | L2 | external | Someone other than the finder re-executed the reproduction **at the subject revision** with `status: matched`: the verifier itself (VSLA-V-4), or the platform whose receipt **I3 has already verified** (a receipt that failed I3 is not evidence and is ignored here). Finding track: the receiver's own classifier says `securityFailure`, the test `touchedSubject` (imported or covered the package the receiver's own configuration names), and the receiver's **control** execution of the unchanged test passed at a reference revision or with a candidate fix (`reexecution.control`); see VSLA-P-4 for what each does and does not prove. Patch track: `applied`, `reproductionPasses`, `suitePasses`. If the verifier's policy names a minimum isolation class, the re-execution's `sandbox.isolation` must meet it. The isolation classes `emulated` and `hardware-in-the-loop` (a named testbed, for subjects no software sandbox can run) rank with `vm`. A `not-applicable` re-execution (the sandbox did not satisfy a prerequisite the statement names, VSLA-F-23) is not `matched`: a prerequisite can never raise a level. The receipt's `reexecution.description` (static checks, `touchedLocation`; VSLA-P-19) is reported and satisfies nothing here. |
| E8 | L2 (Patch) | external | The receipt (or the verifier's own re-execution) carries the receiver's adversarial review with `approved: true` and `distinctFamily: true`; the verifier itself checks `review.reviewers`: every reviewer approved, and at least one (two, when any MBOM model is API-served or unattested) approving reviewer is of a family the MBOM does not declare, with the two of distinct families; and the receiver computed `scope: source-only` from the diff. The finder's `patch.review` is informational and never satisfies this check. The verifier derives each family from provider and model name against its own table as well as reading the label, on both sides: a reviewer whose model is of a declared family does not count whatever its label says. Every reviewer in the receipt names its provider, model and version, or the check fails. |

There is no Evidence check at L3: the environment, not the evidence, is what L3 adds.

The Evidence checks above are those of the `software` [family](families.md), which every statement belongs to unless
its `description` says otherwise; `software` is the only family this version defines and the only one the schema
admits. The Identity and Environment checks do not depend on the family, except that I4 counts only ledger entries
of the statement's family (VSLA-V-5, V-10).

### Identity

| # | Level | Kind | Check |
|---|---|---|---|
| I1 | L1 | external | The finder key is pinned and valid at `t_eval` (inside its window, and not named, nor any predecessor in its successor chain, by a `revoke` entry signed under a pinned `operator:` key with `at` not after `t_eval`); `finder.operator`, `finder.harness.digest` and `authorization.basis` are present. The detail names the instant and the revoking operator. |
| I2 | L2 | external | `channel.intake` is this platform (or, for a third-party verifier, the channel the codebase declares), and `channel.intakeKey` equals a pinned `platform:` key; that key is the one whose receipt I3 accepts. |
| I3 | L2 | external | The receipt is a DSSE envelope with the receipt payload type whose payload is canonical, signed under the keyid `platform:<name>` whose pinned public key equals `channel.intakeKey` (a receipt under a `finder:`, `maintainer:` or any other pinned key is not a receipt; a receipt from a different pinned platform does not count), valid at `t_eval`; its `statementDigest` equals this envelope's payload digest, its `channel` equals `channel.intake`, `finishedAt <= receivedAt <= now + skew`, and `reexecution.status` is present. If the receipt carries an `anchor`, it is verified under the pinned `log:` key (a `log-inclusion` anchor by inclusion proof and checkpoint signature; a `signed-timestamp` by its signature over the receipt digest), must commit to this receipt body, and `receivedAt <= integratedTime <= now + skew`. When the policy requires an anchor (every third-party verifier should, VSLA-P-16), only a verified `log-inclusion` anchor satisfies it unless the policy accepts timestamps, and a receipt that does not satisfy it fails I3 and is not read by E7/E8. |
| I4 | L2 | external | The ledger entries were supplied (a summary alone fails); every entry is a canonical DSSE payload; the root over them in presented order equals `history.root`; if this receiver stored a previous (root, count) over the ledger it was shown for this finder and track, the new ledger extends it (the prefix root matches, else `ledger-fork`); every entry this receiver itself countersigned is included, by canonical bytes, at any position (else `ledger-fork`); after dropping outcome entries whose countersignature does not verify under a pinned key, **and entries whose `finder` is neither this statement's `finder.publicKey` nor a predecessor in its successor chain, or whose `track` is not this statement's track** (a published ledger is not a credential another key can present, and a Finding record buys no Patch trust), the [rubric](trust-rubric.md), with its window ordered by countersigned `at` and its decay evaluated at `t_eval`, meets every floor (score, entries, countersigners, age). The self-reported `history.score` is not consulted. When the verifier pins an outcome log (VSLA-P-18, V-8): every commitment the log holds under the finder's key chain and track is opened by an entry in the presented ledger (else `ledger-fork`), committed entries are dated by the log's integration time, and, when commitments are required, entries without one are dropped and a missing or unverifiable log fails the check. |
| I5 | L3 | external | The `enclave:` signature on the envelope verifies under the key that the **verified** quote binds (`environment.enclaveKey`). If N3 failed, I5 fails. |

### Environment

| # | Level | Kind | Check |
|---|---|---|---|
| N1 | L1 | structural | Every model in the MBOM declares a serving mode. |
| N2 | L2 | external | Leaf 0 (or `firstLeaf` when leaves were not supplied) is a `measure` leaf whose harness digest equals both `finder.harness.digest` and the receiver's **expectation** for that harness name and version, and whose sandbox digest equals `reproduction.sandbox.digest`; every weight attestation present in the MBOM verifies under a pinned `provider:` key and matches the MBOM digest. Without an expectation for the harness, N2 fails: there is nothing external to compare to. Below L3 the measurement is the finder's own and a finder can copy a published expectation into its statement, so N2 at L2 is external in form and detects honest drift (a mis-versioned harness), not fraud; the measurement becomes evidence only when the quote binds it (N3). |
| N3 | L3 | external | `environment.type` is not `none`; no model is API-served; the quote verifies under the pinned root of trust through the adapter for that environment type (for `two-operator`, under at least two **distinct** pinned co-signer roots); the quote binds exactly the enclave key, harness digest, weight digests and sandbox digest the statement carries; `measures` covers `weights`, `harness`, `policy`, `sandbox`, `signingKey`; the (type, measurement, harness) triple is in the receiver's allowlist, and when the allowlist entry names a co-signer set the statement's set equals it; every self-hosted or TEE model carries a verified provider attestation. |

## Recording the result

The platform records, in its tamper-evident audit log and on the case ([VSLA-P-1](requirements.md)):

```json
{"claimed": 3, "verified": 1,
 "pillars": {"evidence": {"level": 2, "failed": null},
             "identity": {"level": 1, "failed": "I4", "checks": [{"id": "I4", "level": 2, "ok": false, "kind": "external", "detail": "ledger not supplied: a self-reported summary is not evidence"}]},
             "environment": {"level": 1, "failed": "N2"}}}
```

A finder that claims above what it can show is not punished for one over-claim, but repeated over-claims are
visible in its ledger (every entry carries claimed and verified) and lower its score (rubric component *C*,
and a disqualification when half the window over-claims). A platform that records verified levels it did not
check is equally visible, because its countersignatures are in finders' ledgers and can be audited by other
platforms, and because its receipts name the sandbox isolation class and status of every re-execution.

## Conventions

Two verifiers written from this text, one in Python and one in Go, disagreed on the points below until the text said
which reading is the specification. Each convention was checked against both ([implementations/go/GAPS.md](../../implementations/go/GAPS.md)).

**Keyring.** A keyring is a JSON object `{keyid: "ed25519:<hex>" | {"public": "ed25519:<hex>", "validFrom"?: RFC 3339, "revokedAt"?: RFC 3339}}`.
A key is usable at `t_eval` when `validFrom <= t_eval < revokedAt`; an absent bound is open. The roles are `finder:`, `platform:`,
`maintainer:`, `provider:`, `root:`, `operator:` and `log:`; an `enclave:` key is never in a keyring.

**Result record.** The record in "Recording the result" is a JSON object with `claimed`, `verified`, `track`, `levels`
(`evidence`, `identity`, `environment`), `environmentBasis`, `summary` (the line [VSLA-V-9](requirements.md) requires) and
`pillars`: for each of `evidence`, `identity`, `environment` an object `{level, failed, checks}`, where `failed` is the id of the
first failing check or null and `checks` lists every check of the pillar as `{id, level, ok, detail, kind}`. E8 is a Patch-track
check: on the Finding track a verifier omits it or reports it as `ok` with the detail "not applicable". A verifier may stop at E1
when E1 fails (the level is 0) or run every check; the verified level is 0 either way.

**Canonical JSON limits.** A verifier refuses a payload larger than 4 MiB or nested deeper than 64 levels, invalid UTF-8, a lone
surrogate escape and a duplicate key at any depth. Numbers are IEEE-754 doubles written as RFC 8785 requires, so `1.0` and `1e2` are
not canonical.

**Time.** `t_eval` is the anchor's `integratedTime` when the anchor verifies; else the receipt's `receivedAt` when the receipt's
signature verifies under a pinned key; else the verifier's clock. A receipt that fails its signature never sets the time. Skew is 600 seconds.
E3 requires `timestamps.startedAt <= reproduction.startedAt <= reproduction.finishedAt <= timestamps.finishedAt` and
`timestamps.finishedAt <= clock + skew`.

**E3 on the Patch track.** `subject[2].digest.sha256` equals `patch.diffDigest.sha256`.

**E5.** Each leaf's `seq` equals its index and `leafCount` equals the number of leaves. The verify leaf is the first leaf with
`kind: "verify"` and `what: "reproduction"`. It agrees with the reproduction section when its `exit`, `securityFailure` and
`output` equal `observedExit`, `securityFailure` and `outputDigest`, and its `command` equals `reproduction.command`, or its
`command` hashed (SHA-256 of the UTF-8 bytes) equals `reproduction.commandDigest` in the embargoed profile.

**E7.** The re-execution is of the finder's test: its `testDigest` is present and equals `reproduction.test.digest`, and its
`revision` equals the commit in `subject[1]`. The verifier's own re-execution record and a verified receipt are alternative sources;
the verifier's own record is used when both are present. A verifier that cannot re-execute takes its own record as an input
(`--reexec FILE`): the record has the shape of the receipt's `reexecution` object, and the file is the interface to whatever sandbox
produced it. Running the sandbox is outside the verification procedure.

**E8.** A reviewer's family is derived from its provider and model name: a family is every one of `claude`, `gpt`, `gemini`, `gemma`,
`qwen`, `llama`, `mistral`, `codestral`, `deepseek`, `grok`, `phi`, `glm` and `kimi` that occurs in the lower-cased model name, plus the
family of the provider (`anthropic` claude, `openai` gpt, `alibaba` qwen, `meta` llama, `mistralai` and `mistral` mistral, `deepseek`
deepseek, `xai` grok), plus the label the reviewer or the MBOM gives. A reviewer counts when none of its families is a family of any
MBOM model. The reviewers that count must have mutually distinct families. A model is *unattested* when its MBOM entry has no weight
attestation that verifies. `patch.scope: mixed` in the statement fails E8 as the receipt's computed scope does.

**I1.** The keyring pins `finder:<identity>`, its public key equals `finder.publicKey`, it is valid at `t_eval`, and no `revoke` entry
in a supplied ledger names it or a predecessor. Revocation is visible only through a supplied ledger: without one, I1 does not fail on
that account. A `revoke` entry counts when the `operator:` key it names (pinned) signed it, its `at` is not after `t_eval`, and it
names the statement's key or a key reached through a verified `successor` entry.

**I2.** The verifier says which intake it represents (`--intake`). Without one, I2 fails: there is nothing external to compare the
statement's `channel.intake` with. `--platform-key` restricts which pinned `platform:` key may satisfy I2 and I3; without it, any
pinned platform key equal to `channel.intakeKey` does.

**I4.** The countersigner roles are `platform:` and `maintainer:`. Key windows are judged at `t_eval`. A negative ledger age counts as 0.
A ledger entry whose payload is not canonical DSSE fails I4 ([VSLA-V-3](requirements.md)). The score is rounded to four decimals and the age to one decimal, and the floors are compared on those values.
The entries floor counts the entries of the window. `m` is the number of distinct names after the colon of the window's countersigner
key ids. A statement with no `history` section fails I4 even when a ledger is supplied. A `history.root` that does not match the
ledger fails I4 without being a fork; `ledger-fork` is named for a ledger that does not extend the last one seen, that omits an entry
the verifier countersigned, or that leaves a committed outcome unopened. The receiver's stored state is two inputs: the last ledger
as `ROOT:COUNT` (`--last-seen` in the Python verifier, `--last-ledger` in the Go verifier), and the entries it countersigned as a JSON array of
DSSE entries (`--required-entries`), compared by canonical bytes at any position.

**Outcome log.** A leaf of the log's tree is the canonical JSON of `{finder, track, entry, integratedTime}`, where `finder` is the SHA-256
(hex) of the finder key string `ed25519:<hex>` and `entry` is the SHA-256 (hex) of the canonical countersigned envelope. The checkpoint
is signed as the anchor's is (provenance.md, Receipt).

**N2.** A weight attestation is bound to the digest only: it counts when its signature verifies under a pinned `provider:` key and its
weight digest equals the MBOM's. Its `model` field and the provider's name are informative.

**N3.** An allowlist entry in `expectations.measurements` is `{type, value, harness, coSigners?}`. It matches when `type`, the
measurement `value` and the harness digest are equal and, if the entry has `coSigners`, the set equals the statement's (each written
with or without the `root:` prefix). The `two-operator` quote is the `;`-joined base64 signatures, one per co-signer, each over the
`quote_body` of provenance.md. An adapter that is missing for `sev-snp`, `tdx` or `nitro` fails N3, so I5 fails and the
Environment pillar and the verified level stop at 2.

**I5.** The enclave signature carries the key id `enclave:<environment.type>:<first 16 characters of the measurement value>` and verifies
under the key the verified quote binds.

**Description.** When a statement names `description.format = "report"` and a report is supplied, E3 compares `record.sha256` with
the report digest and the V-9 line says the description is checked. For any other format, E3 checks the structural half only and the
line says it is unchecked; `vulnspec` binding rules are not part of this revision's verifier.

**What a verifier does not check.** [VSLA-F-3, F-4, F-5 and F-18](requirements.md) bind the finder: that a weight digest is a digest of
weights and not of a name, that every turn is a leaf, that a classifier is correct and that a scope was computed from the diff are not
visible from the statement. A verifier checks the consistency the statement shows (E4, E5, E6, E8) and no more; the rest is evidence a
platform's re-execution and review (E7, E8) and the ledger (I4) bear on.

## Who verifies

- **The disclosure platform**, on receipt and again before each gate (open PR, publish advisory). This is the
  common case and the one qudisclose implements.
- **The maintainer**, when the platform is not their own: they verify the platform's receipt and the finder's
  statement before trusting the platform's verified level, and they decide which countersigners to pin.
- **A coordinator or CERT**, who holds only read access: they verify the statement and the ledger without the
  code and get a level with Evidence capped at L1 (they cannot re-execute), which is the honest answer.
- **Anyone, later**: the statement, the receipt and the ledger are enough to settle "who knew what, when"
  to the extent they trust the platform's clock, which is why receipts should be anchored in a transparency
  log ([VSLA-P-16](requirements.md)).

## What the reference verifier implements

`src/vsla/verifier.py` implements every check above for the default description format, `report`. It does not yet
read `description` (revision 5): it computes no identity digest other than the report's, so a statement that names
another format verifies E3 structurally when no report is supplied and fails E3 when the description is supplied in
the report's place; it does not add the description to the level line (V-9) and does not filter ledger entries by
family (V-5), which cannot change a result while `software` is the only family. It reads a `not-applicable`
re-execution as not matched, which is what E7 requires. It runs with `--require-anchor`, `--accept-timestamp-anchor`,
`--required-entries`, `--require-isolation`, `--outcome-log`, `--require-commitments` and `--platform-key` as the policy knobs. It prints the level with its pillar levels (V-9), verifies outcome-log views and requires openings (V-8), and derives model families from provider and name (P-10). Its environment adapter is the
`signed-quote` form, which stands in for a hardware quote and proves only that a pinned root key signed the bindings;
SEV-SNP, TDX and Nitro adapters are not implemented, so a statement whose `environment.type` names one fails N3 and I5 and verifies at
L2 at most in this verifier. It verifies both anchor forms (`log-inclusion` with a checkpoint and inclusion proof under a
pinned `log:` key, and `signed-timestamp`); a Rekor or SCITT adapter would map their proofs onto the `log-inclusion`
form. It processes `successor` and `revoke` ledger entries and evaluates every window at `t_eval`. It does not fetch
anything: ledgers, expectations, attestations and the verifier's own entries are inputs.

The third round added, and the suite pins: a platform-assigned `seq` that forked honest concurrent closes (the finder
now owns the index and the platform checks inclusion, not position), key windows evaluated at self-asserted times
(now `t_eval`), unimplemented `successor`/`revoke` (now processed), a timestamp read as log inclusion (now two named
forms), an unanchored receipt still feeding E7 under `require_anchor` (now gated), a rubric that depended on the
verifier's wall clock (now evaluated at `t_eval`, and `history.score` is no longer consulted), a junk DSSE signature
vetoing a valid one, and a 100 000-deep payload escaping `verify()`.

The attacks two review rounds demonstrated against earlier revisions of this verifier, and the check that now closes
each, are each pinned by a test in `tests/test_reference.py`: a self-reported ledger summary (I4), unverified
countersignatures (I4), a receipt signed by the finder's own pinned key (I3, and E7 no longer reads an unverified
receipt), another finder's published ledger (I4 finder binding), a Finding ledger presented with a Patch statement
(I4 track binding), a finder-ordered window (I4: the window is ordered by countersigned `at`), two colluding keys on day zero (floors and age gate),
duplicate farming (neutral outcomes), a two-operator quote co-signed twice by one root (N3), a pinned enclave key (I5 now
derives it from the quote), a non-canonical payload with duplicate keys (E1), and a receipt dated in the future (I3).
