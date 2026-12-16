# VSLA verifier in Go

A second implementation of the verifier role, written from the specification, the schema and the shipped examples
and negative vectors only. The author of the Go code did not read the Python reference verifier. It is the same
project's work, written by an AI agent working from the specification and tested against the reference, so it is
evidence that the specification can be implemented from its text, not an independent party's confirmation.

| Result | |
|---|---|
| Examples | all 6 verify at the level they claim |
| Negative vectors | 20 of 20 match their descriptors |
| Against the reference verifier | the verified level agrees on all 26 inputs; the 16 checks agree on 25, and the 26th differs in reporting (see below) |
| Unit tests | 47 |
| Specification gaps found | 28, in [GAPS.md](GAPS.md); 6 (G1, G2, G3, G4, G7, G11) are fixed in the specification, the rest are open |

```bash
cd implementations/go
go build -o vslaverify .
./vslaverify statement.dsse.json --keyring keyring.json [--expectations F] [--report F] [--leaves F] [--receipt F] \
    [--reexec F] [--ledger F] [--intake URL] [--platform-key KEYID] [--require-anchor] [--now RFC3339]
go test .
./run_examples.sh        # the six examples
./run_negative.sh        # the twenty vectors (needs the Python package for the generator)
python ../../tools/differential.py   # both verifiers, check by check
```

The output is one JSON object with the same members as `vsla-verify`. [REPORT.md](REPORT.md) lists what is not
implemented: the `vulnspec` binding rules, the SEV-SNP, TDX and Nitro quote adapters (so L3 is reachable only with a
`signed-quote` environment), the verifier's own sandbox re-execution (`--reexec` takes the result as data) and the
platform-side duties.

## Where the two verifiers differ

- A statement that fails E1 (here: `claimedLevel` missing, NV-04): the Python verifier reports E1 only; the Go verifier
  runs every check. Both end at level 0.
- NV-09 (signed by a key the verifier has not pinned): the Python verifier reads "the finder key is pinned" by key id and
  passes I1, the Go verifier reads it by the public key in `finder.publicKey` and fails I1. Both fail E2 and end at 0.
- The Go verifier lists E8 on the Finding track as "not applicable"; the Python verifier omits it.

These are open items in [GAPS.md](GAPS.md): the specification does not say which is right.
