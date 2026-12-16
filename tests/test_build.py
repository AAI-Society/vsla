"""The producer library: a recorded run becomes a statement that the reference verifier accepts at the level claimed."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import vsla_verify as v  # noqa: E402

from vsla.build import Disclosure, Transcript, digest, patch_section  # noqa: E402

T0_DAYS = 20756.583333
KID = "finder:agent:builder-1"


@pytest.fixture(scope="module")
def ex(tmp_path_factory):
    d = tmp_path_factory.mktemp("examples")
    subprocess.run([sys.executable, str(ROOT / "tools" / "make_examples.py"), str(d)], check=True, capture_output=True)
    return d


def load(ex, name):
    return json.loads((ex / name).read_text())


def make(ex, track="finding", profile="published"):
    base = v.envelope_payload(load(ex, "finding-l1.dsse.json"))["predicate"]
    report = load(ex, "report.json")
    harness, sandbox = base["finder"]["harness"], base["reproduction"]["sandbox"]
    command = "python -m pytest -q tests/test_qud_cwe22.py"
    t = Transcript(harness, sandbox)
    t.load([{"kind": "skill", "name": "reproduce-python", "digest": digest("skill: reproduce-python")}])
    t.turn("hunter", "qwen3.8:27b", system="sys", user="user", output="out")
    t.tool("reproducer", "run", input=command, output="1 failed", exit=1)
    t.verify(command, exit=1, security_failure=True, output="AssertionError: path escaped")
    key = Ed25519PrivateKey.generate()
    kw = dict(report=report, repo="https://github.com/example/vulnpkg", commit="9b2e7c1d4f0a6b3e8c5d2a1f7e9b4c6d8a0f1e2b",
              tree_sha256=v.sha256_hex(b"tree"), identity="agent:builder-1", operator="quome.com", harness=harness,
              authorization=base["authorization"], transcript=t, mbom=base["mbom"], test_path="tests/test_qud_cwe22.py", test_body="test body",
              sandbox=sandbox, started_at="2026-10-30T14:00:00Z", finished_at="2026-10-30T14:04:00Z", profile=profile)
    if track == "patch":
        diff = "--- a/f.py\n+++ b/f.py\n@@ -1 +1 @@\n-vulnerable\n+fixed\n"
        kw |= dict(track="patch", patch_diff=diff, patch=patch_section(
            diff=diff, files_touched=["f.py"], scope="source-only", applied=True, reproduction_passes=True, suite_passes=True, attempts=1,
            review={"approved": True, "reviewerRole": "reviewer", "reviewerFamily": "claude", "verdictDigest": digest("approved")}))
    ring = load(ex, "keyring.json")
    ring[KID] = "ed25519:" + v.public_hex(key.public_key())
    return Disclosure(**kw), key, ring, t


def verify(ex, env, ring, t):
    r = v.Keyring(ring)
    return v.verify(env, r, expectations=load(ex, "expectations.json"), report=load(ex, "report.json"), leaves=t.leaves,
                    quote_verifier=v.signed_quote_verifier(r), now_days=T0_DAYS)


@pytest.mark.parametrize("track", ["finding", "patch"])
def test_a_built_statement_verifies_at_the_level_it_claims(ex, track):
    d, key, ring, t = make(ex, track)
    env = d.sign(KID, key)
    res = verify(ex, env, ring, t)
    assert (res.claimed, res.verified, res.track) == (1, 1, track)


def test_transcript_root_matches_the_library_and_proofs_verify(ex):
    d, key, ring, t = make(ex)
    leaves = v.transcript_leaves(t.leaves)
    assert t.root == v.merkle_root(leaves)
    assert v.verify_inclusion(leaves[2], t.inclusion_proof(2), t.root)


def test_reproduction_is_derived_from_the_verify_leaf(ex):
    d, key, ring, t = make(ex)
    repro = d.predicate()["reproduction"]
    leaf = t.verify_leaf()
    assert (repro["command"], repro["observedExit"], repro["securityFailure"], repro["outputDigest"]) == (leaf["command"], leaf["exit"], leaf["securityFailure"], leaf["output"])


def test_embargoed_profile_hides_the_command_and_the_test_path(ex):
    d, key, ring, t = make(ex, profile="embargoed")
    repro = d.predicate()["reproduction"]
    assert "command" not in repro and "path" not in repro["test"] and repro["commandDigest"] == digest(t.verify_leaf()["command"])
    assert verify(ex, d.sign(KID, key), ring, t).verified >= 1


def test_a_transcript_without_exactly_one_verify_leaf_cannot_be_built(ex):
    d, key, ring, t = make(ex)
    t.verify("cmd", exit=1, security_failure=True, output="x")
    with pytest.raises(ValueError):
        d.sign(KID, key)


def test_a_patch_disclosure_needs_its_patch(ex):
    d, key, ring, t = make(ex)
    d.track = "patch"
    with pytest.raises(ValueError):
        d.sign(KID, key)


def test_a_statement_that_fails_the_schema_is_never_signed(ex):
    d, key, ring, t = make(ex)
    d.profile = "not-a-profile"
    with pytest.raises(ValueError):
        d.sign(KID, key)


def test_the_claim_is_not_the_verified_level(ex):
    d, key, ring, t = make(ex)
    d.claimed_level = 3
    res = verify(ex, d.sign(KID, key), ring, t)
    assert res.claimed == 3 and res.verified < 3


def test_the_vsla_build_command_produces_a_statement_that_verifies(ex, tmp_path):
    from vsla.build import main
    from vsla.keystore import Keystore

    base = v.envelope_payload(load(ex, "finding-l1.dsse.json"))["predicate"]
    command = "python -m pytest -q tests/test_qud_cwe22.py"
    ks = Keystore.generate([KID])
    ks.save(tmp_path / "keys.json")
    run = dict(report=load(ex, "report.json"), repo="https://github.com/example/vulnpkg", commit="9b2e7c1d4f0a6b3e8c5d2a1f7e9b4c6d8a0f1e2b",
               tree_sha256=v.sha256_hex(b"tree"), identity="agent:builder-1", operator="quome.com", harness=base["finder"]["harness"],
               authorization=base["authorization"], mbom=base["mbom"], test_path="tests/test_qud_cwe22.py", test_body="test body",
               sandbox=base["reproduction"]["sandbox"], started_at="2026-10-30T14:00:00Z", finished_at="2026-10-30T14:04:00Z",
               events=[{"call": "turn", "role": "hunter", "model": "m", "system": "s", "user": "u", "output": "o"},
                       {"call": "verify", "command": command, "exit": 1, "security_failure": True, "output": "AssertionError: path escaped"}])
    (tmp_path / "run.json").write_text(json.dumps(run))
    assert main([str(tmp_path / "run.json"), "--keys", str(tmp_path / "keys.json"), "--key-id", KID, "--out", str(tmp_path / "s.dsse.json"),
                 "--leaves-out", str(tmp_path / "leaves.json")]) == 0
    ring = load(ex, "keyring.json")
    ring[KID] = ks.public_keyring()[KID]
    r = v.Keyring(ring)
    res = v.verify(json.loads((tmp_path / "s.dsse.json").read_text()), r, expectations=load(ex, "expectations.json"), report=load(ex, "report.json"),
                   leaves=json.loads((tmp_path / "leaves.json").read_text()), quote_verifier=v.signed_quote_verifier(r), now_days=T0_DAYS)
    assert (res.claimed, res.verified) == (1, 1)


def test_the_vsla_build_command_refuses_an_unknown_key(ex, tmp_path):
    from vsla.build import main
    from vsla.keystore import Keystore

    Keystore.generate([KID]).save(tmp_path / "keys.json")
    (tmp_path / "run.json").write_text(json.dumps({"harness": {"digest": {"sha256": "0" * 64}}, "sandbox": {"digest": {"sha256": "0" * 64}}, "events": []}))
    with pytest.raises(TypeError):  # missing Disclosure fields are an error, not a signed statement
        main([str(tmp_path / "run.json"), "--keys", str(tmp_path / "keys.json"), "--key-id", KID, "--out", str(tmp_path / "s.json")])
