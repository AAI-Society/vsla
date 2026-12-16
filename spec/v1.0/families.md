# Families and description formats

A VSLA statement is evidence about a finding. What the finding *is* was, until revision 5, fixed by the text: a
flaw in code at a git commit, described by a nine-field report of free text and shown by a test. This chapter
names that assumption, so that a statement can say which kind of vulnerability it is about and which format
describes it. Every addition here is optional, no level changes, and a statement written before revision 5 is
verified exactly as before.

## Families

A **family** is a kind of vulnerability whose subject, reproduction and fix have the same shape. Two findings of
one family can be verified by the same procedure; two findings of different families cannot.

Everything in v1.0 that concerns the subject, the reproduction, the control and the patch describes one family.
It is named **`software`** and it is the default: a statement that names no family is a `software` statement.

A family is defined by answering the seven questions v1.0 answers for `software`:

| # | Question | The `software` answer |
|---|---|---|
| 1 | What identifies the thing that has the flaw? | A git commit, and a tree digest when there was no checkout: `subject[1]` ([VSLA-F-2](requirements.md)) |
| 2 | What is a reproduction, and who can re-execute it? | A test run by code with one command ([VSLA-F-5](requirements.md)); anyone with the code at the subject revision and a sandbox |
| 3 | How is a run classified? | The normative classifier over the runner's structured report ([VSLA-F-5](requirements.md)) |
| 4 | What is the control? | The same, unchanged test passing at a reference revision or with a candidate fix ([VSLA-P-4](requirements.md)) |
| 5 | What is a patch, and what limits its scope? | A unified diff; `source-only` for Patch L2 ([VSLA-F-18](requirements.md)) |
| 6 | What is withheld under embargo? | The test path, the command, the prerequisites and the files touched ([profiles](provenance.md#profiles)); the description itself is sealed to the platform |
| 7 | What does each subject position hold? | `subject[0]` the finding, `subject[1]` the revision, and on the Patch track `subject[2]` the patch |

The parts of VSLA that do not depend on the family are unchanged by it: the envelope, the finder identity, the
authorization basis, the model bill of materials, the transcript, the channel and receipt, the ledger and rubric,
and the Environment pillar.

### How a verifier treats a family

- A statement names its family in [`description`](#description-formats). Absent means `software`.
- The predicate schema enumerates the families this version defines, which is `software` alone. A statement that
  names any other family fails check E1, as any statement the schema does not admit does.
- When a later version defines a second family, a verifier whose schema admits that family but which has no
  implementation of its reproduction, classifier and control cannot run that family's external Evidence checks.
  Evidence then stops at L1, and the verifier reports why, as it does for a missing input
  ([VSLA-V-10](requirements.md), [VSLA-V-3](requirements.md)).
- A ledger entry MAY name its family (absent: `software`), and the rubric scores each family's entries separately,
  as it scores each track's: precision on software findings buys no trust on findings of another family
  ([VSLA-V-5](requirements.md)). Checks on the key itself (pinning, validity window, revocation, succession) are
  shared across families, because a key is the same key whatever it signs.
- Subject positions stay positional. A family's definition states what each position holds.

### Adding a family

A family is added by one pull request against this specification that supplies: a definition answering the seven
questions above; at least one registered description format for it; an entry in the registry
([`/schema/description-formats.json`](../../schema/description-formats.json)); and the family's name in the
schema's `family` enumerations (the predicate's `description.family` and the ledger entry's `family`).

No family other than `software` is defined. A finding about a model's behaviour or weights is the obvious next
candidate, and it is hard: the affected set is every model derived from a given set of weights, the condition is a rate over
many inputs, and the reproduction is an evaluation, not a test that fails by assertion. The seven questions have
not been tested against a second family.

## Description formats

The predicate's optional `description` member says which family the finding belongs to, which format describes it,
and which exact description the finder signed against ([VSLA-F-22](requirements.md)):

```json
"description": {
  "family": "software",
  "format": "vulnspec",
  "formatRevision": "0.1.10",
  "schema": {"sha256": "<digest of the format's schema at that revision>"},
  "record": {"sha256": "<digest of the exact description>"}
}
```

- **Default.** An absent `description` means family `software`, format `report`: the nine-field report, with
  `subject[0]` computed as before.
- **Digests go in, bodies stay out.** The description travels beside the statement, as the report does, and is
  sealed to the platform in the embargoed profile.
- **`subject[0]` is the format's identity digest.** Each format defines a digest that identifies the finding and
  does not change between the Finding statement and a later Patch statement, because [tracks](tracks.md) requires
  both to carry the same `subject[0]`. For `report` it is the report digest.
- **`record` names the exact description.** A structured description can change after the finding is signed (a
  fix lands, a check is added). `record` says which version the finder wrote this statement against, by the
  format's record-digest rule.
- **Canonical form.** A format's digests are computed over RFC 8785 canonical JSON, as everything else in VSLA is.
- **A format the verifier does not implement.** The verifier cannot recompute the digests. Check E3 then runs its
  structural half only, as it does when the report is not supplied, and the verifier reports the description as
  `unchecked` ([VSLA-V-9, V-10](requirements.md)). A format name is an identifier: a verifier never fetches a
  schema or a specification because a statement names one.

### The registry

Families and formats are listed in one file, [`/schema/description-formats.json`](../../schema/description-formats.json),
changed by pull request under this specification's own governance, so that every change is reviewed and dated.

An entry for a format needs: a public specification; a schema, with a digest per revision; an identity-digest rule
and a record-digest rule; at least one implementation that computes both; and test vectors (a description with its
two digests). An entry that does not yet meet these is listed with `status: "proposed"`, and a statement MAY name
it; `status: "registered"` says the criteria are met.

The same file lists the fact names a [prerequisite](provenance.md#prerequisites) can use.

### `report`

The nine-field report of v1.0 (`title`, `description`, `repo`, `package`, `affected_versions`, `proof_of_concept`,
`cwe`, `cvss_vector`, `suggested_fix`). Its identity digest and its record digest are the same value, the report
digest of [provenance](provenance.md#subject). A statement need not name it.

### `vulnspec`

VulnSpec is a JSON record that describes a software vulnerability in checkable parts: the vulnerable component and
its affected versions, the vulnerable locations pinned to source, the flows from the component's own entrypoints to
those locations, the conditions the flaw needs, the reproduction as a pinned test with a control, the fix as a
guarantee any repair must restore, and a list of claims, each with the check that would confirm or refute it. A
record declares how much of itself a machine can decide and whether a patch exists.

It is listed as **proposed**: the format is a draft (revision 0.1.10, one implementation) and its specification is
not yet published at a public location, which the entry criteria require. `formatRevision` and the schema digest
say which definition a record was written against.

Binding rules between a statement and the record it names:

| Statement | Record | Rule |
|---|---|---|
| `subject[0].digest.sha256` | the stable-view digest | Equal. The stable view leaves out what changes without the flaw changing (patch status, fix commits, references, claims, the schema stamp), so a Patch statement written after the fix lands still carries the Finding's `subject[0]` |
| `description.record.sha256` | the digest of the whole record | Equal |
| `subject[1].digest.gitCommit` | the revision of the source context the record's test runs against | Equal |
| `reproduction.revision` | the same revision | Equal (already required to equal `subject[1]`) |
| `reproduction.test.digest` | the record's test digest | Equal |
| `reproduction.expectedExit`, `reproduction.command` | the record's expected exit and command | Equal; in the embargoed profile the command is compared by digest |
| `reproduction.requires` | the conditions the record's reproduction says it satisfies and marks as required of the environment | The same list; it is not written twice by hand |

These are structural checks (the finder wrote both sides). They reject a statement and a record that do not
describe the same thing, and they raise no level (check E3).

Under embargo the record is sealed to the platform like the test and the command, because it says where the flaw
is. The format defines a public view for an open ledger or an advisory, which reveals the least by default and
commits to every other member, and the maintainer decides what more an advisory reveals.

A record of any degree of formality is acceptable. The table below says which parts of a record each check needs.

## Checks a platform gains from a structured description

These apply when the description is of a format whose registry entry defines static checks, and the platform
implements the format ([VSLA-P-19](requirements.md)). Each is the platform's own check, made against its own
checkout, and each goes in the receipt's `reexecution.description`. None raises a level by itself; a policy can
gate on them.

| Check | What the platform does | What it shows | What it does not show |
|---|---|---|---|
| Static checks before the sandbox | Validates the record, then confirms at the subject revision that each named file has the stated blob id, each function exists, each line range lies inside its function, and each call is on its stated line | The description matches the code it claims to describe | That the described behaviour is a vulnerability |
| Location coverage (`touchedLocation`) | During its re-execution, measures whether the test executed the vulnerable location the record names | The test exercises the code the description is about | That the test proves the flaw; it is still the finder's test |
| Control from the record | MAY use the control revision the record names, as it can use `introducedIn` | Nothing new; it saves the platform a search | The platform still chooses its control |
| Patch touches the location (`touchesLocation`) | Compares the diff's files with the record's vulnerable locations | The fix is where the flaw was said to be, or is visibly somewhere else | That the fix is complete |
| Review per stated flow (`flowReview`) | Gives its reviewer the record's flows and records a verdict per flow | Which stated routes to the flaw the diff closes | Routes the record did not state |

**Static checks are cheap admission.** They need no build and no execution. A record that names a function absent
from the subject revision can be refused before any sandbox time is spent, with the failed check as the auditable
reason ([VSLA-P-12](requirements.md)).

**Location coverage does not replace `touchedSubject`.** The location is written by the finder, like the package
name VSLA refuses to take from a report. It counts only after the platform's static check has confirmed the
location, and only if it lies inside the package the platform's own configuration names. `touchedSubject` stays
the requirement for E7; `touchedLocation` is reported beside it.

**Untrusted input.** A record still has prose in it, and [VSLA-F-7](requirements.md) applies to it unchanged. The gain
is that an agent can act on the typed fields and treat the prose as display text.

## Status

Not proposed and not defined here: requiring a structured description at any level, a track for mitigations, and
any family other than `software`. Location coverage is specified and not yet implemented by any platform. The
reference verifier does not yet implement any format other than `report`
([verification](verification.md#what-the-reference-verifier-implements)).
