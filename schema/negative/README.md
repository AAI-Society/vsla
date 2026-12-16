# Negative test vectors

Statements and verifier inputs that a conformant verifier MUST NOT accept at the level they claim. A conformance
claim ([conformance.md](../../spec/v1.0/conformance.md)) for the verifier role (`VSLA-V-*`) reports its result on these.

## What is committed

[`vectors.json`](vectors.json) holds **descriptors only**: for each vector an id (`NV-01` to `NV-20`), a title, the
requirement ids it violates (`violates`), the base example it is built from, how it is built (edits to the statement,
edits to the verifier inputs, how it is signed), and the expectation (`expect`): the verified level, and the check ids
that MUST be among the failed checks. A descriptor contains no key, no signature and no digest of one, so it is the same
on every run.

The signed statements are **not** committed. They depend on keys, and the keys are generated fresh on every run. The
generator [`tools/make_negative.py`](../../tools/make_negative.py) builds them with throwaway keys, and writes beside each
statement the keyring that pins those keys and the list of inputs it must be verified with:

```bash
python tools/make_negative.py /tmp/vsla-negative            # builds base/ and vectors/
python tools/make_negative.py /tmp/vsla-negative --check    # builds, verifies every vector with the reference verifier, exits 1 on a miss
python tools/make_negative.py --descriptors                 # prints the content of vectors.json
```

For vector `NV-xx` the output directory holds `vectors/NV-xx.dsse.json` (the statement), `NV-xx.keyring.json` (the
pinned keys), and `NV-xx.inputs.json` (paths of the report, leaves, expectations, ledger, re-execution and receipt to pass,
and the intake the verifier represents). A verifier other than the reference verifier verifies each vector with those
inputs at the evaluation instant 2026-10-30T14:00:00Z, and compares its result with `expect`.

## How the descriptors are used

`tests/test_negative.py` builds the vectors into a temporary directory, verifies each with the reference verifier,
checks that it lands below the level its base example verifies at, and checks that the committed `vectors.json` equals the
generator's output. The vectors are deliberately few: each one breaks one requirement, and a verifier that fails to reject
it has a conformance gap at that requirement. They are not a fuzzing corpus.

## Descriptor fields

| Field | Meaning |
|---|---|
| `id`, `title` | the vector and what is wrong with it |
| `violates` | the `VSLA-*` requirement ids the vector breaks |
| `base` | the example in `schema/examples` it starts from |
| `signing` | `pinned`: edited, then signed by a fresh finder key the vector's keyring pins; `unpinned`: signed by a key the keyring does not contain; `tampered`: edited after signing, original signature kept; `original`: statement unchanged, the verifier inputs are what is wrong |
| `ops` | edits to the statement: `set` or `delete` at a dotted path (integers index lists) |
| `inputs` | edits to the verifier inputs: `drop` (inputs not supplied), `set.expected_intake`, `file_ops` (edits to a side file), `ledger_head` (truncate the ledger), `use_ledger` (a different ledger file), `no_quote_verifier` |
| `expect.verified` | the level a conformant verifier reports |
| `expect.fails` | check ids that MUST fail; other checks can fail too, because one edit can break more than one check |
