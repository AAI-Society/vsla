# Contributing

VSLA is maintained by the Advanced AI Society (see [NOTICE](NOTICE) and [GOVERNANCE.md](GOVERNANCE.md)). Contributions are welcome as issues and pull requests. By taking part you agree to the [code of conduct](CODE_OF_CONDUCT.md).

## Proposing a specification change

Open an issue first, using the "Specification change proposal" template, before you write a pull request. The issue must name:

- the requirement ids affected (`VSLA-F-*`, `VSLA-P-*`, `VSLA-V-*`), or say that the change adds one;
- the threats affected (`T1` to the last row of [spec/v1.0/threats.md](spec/v1.0/threats.md)), and whether the change moves a threat between defeated, mitigated and recorded;
- the levels and tracks affected, and whether a statement written under the current revision still verifies.

Comments on the paper go in the [Google Doc](https://docs.google.com/document/d/1rXMhJPS1SQtazgR_-1UMWoz8-KeJDoyQ/edit?usp=sharing&rtpof=true&sd=true) linked from the README. The specification, schema and verifier are changed through issues and pull requests here.

## Reporting a verifier bypass

If the reference verifier grants a level it did not check, use the "Verifier bypass" issue template and name the requirement or check that is bypassed. If a deployed system is affected, follow [SECURITY.md](SECURITY.md) and do not file publicly.

## Running the tests

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest -q
```

Python 3.12 or later is required. The tests generate fresh keys and signed examples into a temporary directory through `tools/make_examples.py`; they do not modify `schema/examples`. To regenerate the checked-in examples, run `python tools/make_examples.py`.

## The test rule

A change to the specification needs a test that fails before the change and passes after it. If no test is possible (an editorial change, a rationale, a definition the verifier does not check), the pull request states the reason. A change to the verifier needs a regression test for the behaviour it fixes. Add an entry under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).

## Licences

- The specification (`spec/`), the paper (`paper/`) and the figures (`figures/`, `assets/`) are licensed [CC BY 4.0](LICENSE-SPEC).
- The schema, the tools and the tests are licensed [Apache 2.0](LICENSE).

By submitting a contribution you license it under the licence that covers the files you changed.

## Maintenance

Copyright (c) 2026 Quome, Inc. Quome, Inc. donated the repository to the Advanced AI Society, which maintains it (see [NOTICE](NOTICE)).

## Changing the gRPC interface

Edit `proto/vsla/v1/vsla.proto`, run `tools/gen_proto.sh` (needs `pip install -e ".[dev]"`) and commit the regenerated files in `src/vsla/v1/`. CI fails when they are stale. Add only fields; do not renumber or reuse a number.

## Cutting a release

1. Update `version` in `pyproject.toml` and move the `[Unreleased]` section of `CHANGELOG.md` under the new version.
2. Merge to `main` with the tests passing.
3. Tag the commit `vX.Y.Z` (the tag must equal the package version) and push the tag.
4. The `release` workflow builds the files and creates a **draft** release. Review it and publish it from the GitHub releases page.
