"""The producer side: record a run, build the statement, sign it.

    from vsla.build import Transcript, Disclosure
    t = Transcript(harness, sandbox)                      # leaf 0 measures the harness and the sandbox
    t.turn("hunter", "model-name", system=..., user=..., output=...)
    t.tool("reproducer", "run", input=command, output=stdout, exit=1)
    t.verify(command, exit=1, security_failure=True, output=stdout)
    d = Disclosure(report=report, repo="https://github.com/o/r", commit=sha, tree_sha256=tree, identity="agent:x", operator="o.com",
                   harness=harness, authorization={...}, transcript=t, mbom=mbom, test_path=..., test_body=..., sandbox=sandbox,
                   started_at=..., finished_at=...)
    envelope = d.sign("finder:agent:x", private_key)

A Disclosure claims level 1 unless told otherwise. Levels 2 and 3 are not something a finder can give itself: pass
`channel`, `history` or `environment` that a platform, a ledger or an attested environment supplied, and a verifier
decides what it was worth. The reproduction section is derived from the transcript's verify leaf, so the statement and its
transcript cannot disagree about the command, the exit status or the output digest.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import verifier as v


def digest(data: bytes | str) -> dict[str, str]:
    """The digest form every VSLA document uses: {"sha256": hex}."""
    return {"sha256": v.sha256_hex(data.encode() if isinstance(data, str) else data)}


class Transcript:
    """The ordered record of a run. Every model turn, tool call and verification step is a leaf; the Merkle root over
    them goes in the statement. Bodies are not stored: a leaf carries digests of what was said, not the text."""

    def __init__(self, harness: dict[str, Any], sandbox: dict[str, Any]) -> None:
        self._leaves: list[dict[str, Any]] = [{"seq": 0, "kind": "measure", "harness": harness["digest"], "sandbox": sandbox["digest"]}]

    def _add(self, **leaf: Any) -> int:
        seq = len(self._leaves)
        self._leaves.append({"seq": seq, **leaf})
        return seq

    def load(self, components: list[dict[str, Any]]) -> int:
        """Record what the harness loaded (an MCP server, a skill, a plugin). Returns the leaf index for `loadedAtLeaf`."""
        return self._add(kind="load", components=components)

    def turn(self, role: str, model: str, *, system: bytes | str, user: bytes | str, output: bytes | str) -> int:
        return self._add(kind="turn", role=role, model=model, system=digest(system), user=digest(user), output=digest(output))

    def tool(self, role: str, name: str, *, input: bytes | str, output: bytes | str, exit: int | None = None) -> int:
        leaf: dict[str, Any] = {"kind": "tool", "role": role, "name": name, "input": digest(input), "output": digest(output)}
        if exit is not None:
            leaf["exit"] = exit
        return self._add(**leaf)

    def verify(self, command: str, *, exit: int, security_failure: bool, output: bytes | str, what: str = "reproduction") -> int:
        """The step that runs the test. Exactly one is expected; the statement's reproduction section is derived from it."""
        return self._add(kind="verify", what=what, command=command, exit=exit, securityFailure=security_failure, output=digest(output))

    @property
    def leaves(self) -> list[dict[str, Any]]:
        return [dict(x) for x in self._leaves]

    @property
    def root(self) -> str:
        return v.merkle_root(v.transcript_leaves(self._leaves))

    def verify_leaf(self) -> dict[str, Any]:
        found = [x for x in self._leaves if x["kind"] == "verify" and x.get("what") == "reproduction"]
        if len(found) != 1:
            raise ValueError(f"the transcript needs exactly one reproduction verify leaf; it has {len(found)}")
        return found[0]

    def section(self, sealed_to: str | None = None) -> dict[str, Any]:
        out = {"algorithm": "rfc6962-sha256", "root": self.root, "leafCount": len(self._leaves), "firstLeaf": self._leaves[0]}
        if sealed_to:
            out["sealedTo"] = sealed_to
        return out

    def inclusion_proof(self, index: int) -> list[tuple[str, str]]:
        return v.inclusion_proof(v.transcript_leaves(self._leaves), index)


def patch_section(*, diff: str, files_touched: list[str], scope: str, applied: bool, reproduction_passes: bool, suite_passes: bool,
                  attempts: int, review: dict[str, Any]) -> dict[str, Any]:
    return {"diffDigest": digest(diff), "filesTouched": files_touched, "scope": scope, "applied": applied,
            "reproductionPasses": reproduction_passes, "suitePasses": suite_passes, "attempts": attempts, "review": review}


@dataclass
class Disclosure:
    report: dict[str, Any]
    repo: str                      # the subject repository URL
    commit: str                    # the revision the test fails at
    tree_sha256: str               # sha256 of the tree at that revision, hex
    identity: str                  # finder.identity, for example "agent:researcher-1"
    operator: str
    harness: dict[str, Any]        # {name, version, digest: {sha256}}
    authorization: dict[str, Any]  # {basis, ref}
    transcript: Transcript
    mbom: dict[str, Any]
    test_path: str
    test_body: bytes | str
    sandbox: dict[str, Any]        # {backend, isolation, digest}
    started_at: str
    finished_at: str
    expected_exit: int = 1
    test_started_at: str | None = None
    test_finished_at: str | None = None
    track: str = "finding"
    patch: dict[str, Any] | None = None   # from patch_section(); required when track == "patch"
    patch_diff: str | None = None         # the diff text, for the subject digest; required when track == "patch"
    claimed_level: int = 1
    profile: str = "published"            # "embargoed" replaces the command and test path with digests
    sealed_to: str | None = None
    injection: dict[str, Any] = field(default_factory=lambda: {"scannerFlags": [], "modelFlagged": False})
    channel: dict[str, Any] | None = None
    history: dict[str, Any] | None = None
    environment: dict[str, Any] | None = None

    def subject(self) -> list[dict[str, Any]]:
        rd = v.report_digest(self.report)
        subj = [{"name": "finding:" + rd[:4], "digest": {"sha256": rd}},
                {"name": "git+" + self.repo, "digest": {"gitCommit": self.commit, "sha256": self.tree_sha256}}]
        if self.track == "patch":
            subj.append({"name": "patch:" + rd[:4], "digest": digest(self.patch_diff or "")})
        return subj

    def reproduction(self) -> dict[str, Any]:
        leaf = self.transcript.verify_leaf()
        repro: dict[str, Any] = {
            "test": {"path": self.test_path, "digest": digest(self.test_body)}, "command": leaf["command"],
            "expectedExit": self.expected_exit, "observedExit": leaf["exit"], "securityFailure": leaf["securityFailure"],
            "revision": self.commit, "executor": "code", "sandbox": self.sandbox, "outputDigest": leaf["output"],
            "startedAt": self.test_started_at or self.started_at, "finishedAt": self.test_finished_at or self.finished_at}
        if self.profile == "embargoed":
            repro["commandDigest"] = digest(repro.pop("command"))
            repro["test"].pop("path")
        return repro

    def predicate(self) -> dict[str, Any]:
        if self.track == "patch" and (self.patch is None or self.patch_diff is None):
            raise ValueError("a patch disclosure needs patch= (from patch_section) and patch_diff=")
        p: dict[str, Any] = {
            "vslaVersion": "1.0", "track": self.track, "claimedLevel": self.claimed_level, "profile": self.profile,
            "finder": {"identity": self.identity, "publicKey": "", "operator": self.operator, "harness": self.harness},
            "authorization": self.authorization, "mbom": self.mbom, "transcript": self.transcript.section(self.sealed_to),
            "reproduction": self.reproduction(), "injection": self.injection,
            "timestamps": {"startedAt": self.started_at, "finishedAt": self.finished_at}}
        if self.track == "patch":
            p["patch"] = self.patch
        for k in ("channel", "history", "environment"):
            if getattr(self, k) is not None:
                p[k] = getattr(self, k)
        return json.loads(json.dumps(p))

    def statement(self, public_key_hex: str) -> dict[str, Any]:
        pred = self.predicate()
        pred["finder"]["publicKey"] = "ed25519:" + public_key_hex
        return v.statement(self.subject(), pred)

    def sign(self, keyid: str, key: Ed25519PrivateKey, *, extra_signers: list[tuple[str, Ed25519PrivateKey]] | None = None) -> dict[str, Any]:
        """The DSSE envelope, signed by the finder key (and, for a statement claiming L3, the enclave key in extra_signers).
        The statement is checked against the predicate schema first; a statement that fails it is never signed."""
        stmt = self.statement(v.public_hex(key.public_key()))
        ok, detail = v._schema_ok(stmt["predicate"])
        if not ok:
            raise ValueError(detail)
        return v.sign_envelope(stmt, [(keyid, key), *(extra_signers or [])])


def main(argv: list[str] | None = None) -> int:
    """vsla-build RUN.json --keys KEYS.json --key-id finder:... --out STATEMENT.dsse.json [--leaves-out leaves.json]

    RUN.json holds the Disclosure fields (report, repo, commit, tree_sha256, identity, operator, harness, authorization, mbom,
    test_path, test_body, sandbox, started_at, finished_at, and the optional ones) and "events": the transcript, in order, each
    {"call": "load"|"turn"|"tool"|"verify", ...arguments of the Transcript method}."""
    import argparse
    import sys

    from .keystore import Keystore

    ap = argparse.ArgumentParser(description="Build and sign a VSLA statement from a recorded run.")
    ap.add_argument("run")
    ap.add_argument("--keys", required=True, help="keystore JSON (mode 600); create one with vsla-serve --init-key")
    ap.add_argument("--key-id", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--leaves-out", help="write the transcript leaves here, for a verifier")
    a = ap.parse_args(argv)
    spec = json.loads(open(a.run).read())
    events = spec.pop("events")
    t = Transcript(spec["harness"], spec["sandbox"])
    for e in events:
        call = e.pop("call")
        if call not in ("load", "turn", "tool", "verify"):
            print(f"unknown event call: {call}", file=sys.stderr)
            return 2
        getattr(t, call)(**e)
    key = Keystore.load(a.keys).get(a.key_id)
    if key is None:
        print(f"no such key: {a.key_id}", file=sys.stderr)
        return 2
    env = Disclosure(transcript=t, **spec).sign(a.key_id, key)
    with open(a.out, "w") as f:
        json.dump(env, f, indent=2)
    if a.leaves_out:
        with open(a.leaves_out, "w") as f:
            json.dump(t.leaves, f, indent=2)
    print(f"wrote {a.out}: claimed L{spec.get('claimed_level', 1)}, transcript root {t.root}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(main())
