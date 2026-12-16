---
name: Verifier bypass
about: The reference verifier grants a level it did not check, or accepts a statement it should reject
title: "[bypass] "
labels: bug
---

<!-- If a deployed system (an intake or verifier built on VSLA) is affected, do NOT file this publicly. Follow SECURITY.md. -->

**Requirement or check bypassed** (a requirement id such as VSLA-V-4, or the verifier check name such as `ledger-fork`; required):

**Level claimed and level verified** (for example "claimed L2, verified L2; should be L1"):

**Pillar affected** (Evidence, Identity or Environment):

**Threat id from spec/v1.0/threats.md, if one applies** (for example T7):

**Steps to reproduce** (the exact `tools/vsla_verify.py` command line, and the inputs):

**Failing test** (a pytest function that fails today and passes once fixed; or say why you cannot provide one):

**Expected behaviour, and the text of the specification it follows from:**

**Version** (spec revision, package version, commit):
