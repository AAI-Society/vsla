# Security policy

This repository holds a specification, a JSON schema and a reference verifier.

To report a vulnerability that affects a deployed system (an intake or verifier built on VSLA), contact the maintainers
privately through the Advanced AI Society (https://advancedaisociety.org) and do not open a public issue.

A report that the reference verifier grants a level it did not check is welcome as a public issue or pull request once
no deployed system is affected.
Say which requirement or check is bypassed and include a failing test where you can.

## Supported versions

| Specification | Package `vsla` | Supported |
|---|---|---|
| v1.0 revision 5 | 1.0.0 | Yes |
| v1.0 revisions 1 to 4 | none released | No: superseded by revision 5 |

## What to expect after a report

1. Acknowledgement of receipt.
2. Triage: the maintainers reproduce the report and name the requirement, check and threat id it concerns, and tell you whether it is accepted.
3. Fix: a patch to the verifier, schema or specification, with a regression test.
4. Disclosure: coordinated with you, and credited unless you ask otherwise, and the fix is recorded in [CHANGELOG.md](CHANGELOG.md).
