"""Conventions the specification fixes after the second implementation found them open (verification.md, Conventions)."""

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import vsla_verify as v  # noqa: E402

T0_DAYS = 20756.583333
INTAKE = "https://cvd.example.org/mcp"


@pytest.fixture(scope="module")
def ex(tmp_path_factory):
    d = tmp_path_factory.mktemp("examples")
    subprocess.run([sys.executable, str(ROOT / "tools" / "make_examples.py"), str(d)], check=True, capture_output=True)
    return d


def load(ex, name):
    return json.loads((ex / name).read_text())


def full(ex, name, **over):
    patch = "patch" in name
    ring = v.Keyring.load(ex / "keyring.json")
    kw = dict(expectations=load(ex, "expectations.json"), report=load(ex, "report.json"), leaves=load(ex, "leaves.json"),
              ledger_entries=load(ex, "ledger-patch.json" if patch else "ledger.json"), reexecution=load(ex, "reexecution-patch.json" if patch else "reexecution.json"),
              expected_intake=INTAKE, quote_verifier=v.signed_quote_verifier(ring), now_days=T0_DAYS)
    if (ex / f"{name}.receipt.dsse.json").exists():
        kw["receipt"] = load(ex, f"{name}.receipt.dsse.json")
    kw.update(over)
    return v.verify(load(ex, f"{name}.dsse.json"), ring, **kw)


def failed(res):
    return {c.id for p in res.pillars.values() for c in p.checks if not c.ok}


def test_the_examples_still_verify_at_their_claimed_level(ex):
    for name, lvl in [("finding-l2", 2), ("patch-l2", 2)]:
        assert full(ex, name).verified == lvl


def test_i2_fails_when_the_verifier_names_no_intake(ex):
    assert "I2" in failed(full(ex, "finding-l2", expected_intake=None))


def test_e5_requires_seq_to_equal_the_leaf_index(ex):
    leaves = load(ex, "leaves.json")
    leaves[3]["seq"] = 99
    assert "E5" in failed(full(ex, "finding-l1", leaves=leaves))


def test_e7_requires_the_finders_test_digest(ex):
    rx = load(ex, "reexecution.json")
    rx["testDigest"] = {"sha256": "0" * 64}
    assert "E7" in failed(full(ex, "finding-l2", reexecution=rx))
    rx.pop("testDigest")
    assert "E7" in failed(full(ex, "finding-l2", reexecution=rx))


def test_e3_binds_the_patch_diff_to_subject_2(ex):
    env = load(ex, "patch-l1.dsse.json")
    stmt = v.envelope_payload(env)
    stmt["subject"][2]["digest"] = {"sha256": "1" * 64}
    # re-sign with the example's finder key is not possible; E2 fails too, E3 is what this test reads
    res = v.verify({**env, "payload": base64.b64encode(v.canonical(stmt)).decode()}, v.Keyring.load(ex / "keyring.json"),
                   report=load(ex, "report.json"), leaves=load(ex, "leaves.json"), now_days=T0_DAYS)
    assert "E3" in failed(res)


def test_i1_requires_the_pinned_key_to_be_the_statements_key(ex):
    ring = load(ex, "keyring.json")
    other = v.public_hex(__import__("cryptography.hazmat.primitives.asymmetric.ed25519", fromlist=["x"]).Ed25519PrivateKey.generate().public_key())
    ring["finder:agent:researcher-1"] = "ed25519:" + other
    res = v.verify(load(ex, "finding-l1.dsse.json"), v.Keyring(ring), report=load(ex, "report.json"), leaves=load(ex, "leaves.json"), now_days=T0_DAYS)
    assert "I1" in failed(res) and "E2" in failed(res)


def test_a_receipt_with_a_bad_signature_does_not_set_the_evaluation_time(ex):
    rc = load(ex, "finding-l2.receipt.dsse.json")
    rc["signatures"][0]["sig"] = base64.b64encode(b"\0" * 64).decode()
    res = full(ex, "finding-l2", receipt=rc)
    assert "I3" in failed(res)


def test_a_payload_nested_deeper_than_64_is_refused():
    deep = b"[" * 65 + b"]" * 65
    with pytest.raises(ValueError):
        v.parse_canonical(deep)
    ok = b"[" * 63 + b"]" * 63
    assert v.parse_canonical(ok) is not None
