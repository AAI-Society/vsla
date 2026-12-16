"""The gRPC service and its Python client, against a real in-process server on loopback.

The parity test is the one that matters: a statement built and signed through the service verifies to the same
result as the same inputs given directly to the reference verifier.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

grpc = pytest.importorskip("grpc")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import vsla_verify as v  # noqa: E402

from vsla.client import Client  # noqa: E402
from vsla.service import Keystore, serve  # noqa: E402

T0_DAYS = 20756.583333
FINDER = "finder:agent:researcher-1"


@pytest.fixture(scope="module")
def ex(tmp_path_factory):
    d = tmp_path_factory.mktemp("examples")
    subprocess.run([sys.executable, str(ROOT / "tools" / "make_examples.py"), str(d)], check=True, capture_output=True)
    return d


@pytest.fixture(scope="module")
def svc():
    ks = Keystore.generate([FINDER, "finder:agent:other"])
    server, port = serve(ks, "127.0.0.1:0")
    with Client(f"127.0.0.1:{port}") as c:
        yield c, ks
    server.stop(0)


def load(ex, name):
    return json.loads((ex / name).read_text())


def rekeyed(ex, c):
    """The L1 example statement with the finder's key replaced by the service's key, and a keyring that pins it."""
    ring = load(ex, "keyring.json")
    ring[FINDER] = c.public_keys()[FINDER]
    stmt = v.envelope_payload(load(ex, "finding-l1.dsse.json"))
    stmt["predicate"]["finder"]["identity"] = "agent:researcher-1"
    stmt["predicate"]["finder"]["publicKey"] = ring[FINDER]
    return ring, stmt


def test_public_keys_are_the_keystore_public_keys(svc):
    c, ks = svc
    assert c.public_keys() == ks.public_keyring()


def test_transcript_root_and_proof_match_the_library(svc, ex):
    c, _ = svc
    leaves = load(ex, "leaves.json")
    root, n = c.build_transcript(leaves)
    lib = v.transcript_leaves(leaves)
    assert (root, n) == (v.merkle_root(lib), len(leaves))
    proot, path = c.inclusion_proof(leaves, 1)
    assert proot == root and v.verify_inclusion(lib[1], path, root)


def test_inclusion_proof_past_the_end_is_out_of_range(svc, ex):
    c, _ = svc
    with pytest.raises(grpc.RpcError) as e:
        c.inclusion_proof(load(ex, "leaves.json"), 10_000)
    assert e.value.code() == grpc.StatusCode.OUT_OF_RANGE


def test_build_sign_verify_matches_the_reference_verifier(svc, ex):
    c, _ = svc
    ring, stmt = rekeyed(ex, c)
    built = c.build_statement(stmt["subject"], stmt["predicate"])
    assert built.schema_valid, built.schema_detail
    assert built.digest == v.sha256_hex(built.statement) and built.statement == v.canonical(json.loads(built.statement))
    env = c.sign(built.statement, [FINDER])
    kw = dict(expectations=load(ex, "expectations.json"), report=load(ex, "report.json"), leaves=load(ex, "leaves.json"))
    via_service = c.verify(env, ring, now_days=T0_DAYS, **kw)
    direct = v.verify(env, v.Keyring(ring), quote_verifier=v.signed_quote_verifier(v.Keyring(ring)), now_days=T0_DAYS, **kw)
    assert via_service.detail == direct.to_dict()
    assert (via_service.claimed, via_service.verified) == (direct.claimed, direct.verified)
    assert via_service.verified >= 1


def test_a_tampered_envelope_verifies_lower_through_the_service(svc, ex):
    c, _ = svc
    ring, stmt = rekeyed(ex, c)
    env = c.sign(c.build_statement(stmt["subject"], stmt["predicate"]).statement, [FINDER])
    env["signatures"][0]["sig"] = env["signatures"][0]["sig"][:-4] + "AAAA"
    kw = dict(expectations=load(ex, "expectations.json"), report=load(ex, "report.json"), leaves=load(ex, "leaves.json"))
    assert c.verify(env, ring, now_days=T0_DAYS, **kw).verified == 0


def test_an_invalid_predicate_is_reported_not_signed(svc, ex):
    c, _ = svc
    ring, stmt = rekeyed(ex, c)
    bad = {**stmt["predicate"]}
    bad.pop("finder")
    built = c.build_statement(stmt["subject"], bad)
    assert not built.schema_valid
    with pytest.raises(grpc.RpcError) as e:
        c.sign(built.statement, [FINDER])
    assert e.value.code() in (grpc.StatusCode.INVALID_ARGUMENT,)


def test_sign_refuses_a_statement_naming_another_key(svc, ex):
    c, _ = svc
    ring, stmt = rekeyed(ex, c)
    with pytest.raises(grpc.RpcError) as e:
        c.sign(c.build_statement(stmt["subject"], stmt["predicate"]).statement, ["finder:agent:other"])
    assert e.value.code() == grpc.StatusCode.PERMISSION_DENIED


def test_sign_refuses_non_finder_and_unknown_keys(svc, ex):
    c, _ = svc
    ring, stmt = rekeyed(ex, c)
    s = c.build_statement(stmt["subject"], stmt["predicate"]).statement
    with pytest.raises(grpc.RpcError) as e:
        c.sign(s, ["platform:x"])
    assert e.value.code() == grpc.StatusCode.PERMISSION_DENIED
    with pytest.raises(grpc.RpcError) as e:
        c.sign(s, ["finder:nobody"])
    assert e.value.code() == grpc.StatusCode.NOT_FOUND


def test_malformed_json_is_invalid_argument(svc):
    from vsla.v1 import vsla_pb2 as pb

    c, _ = svc
    with pytest.raises(grpc.RpcError) as e:
        c._stub.BuildStatement(pb.BuildStatementRequest(subject_json=b"{", predicate_json=b"{}"))
    assert e.value.code() == grpc.StatusCode.INVALID_ARGUMENT


def test_trust_score_matches_the_library(svc, ex):
    c, _ = svc
    entries = [{"outcome": "accepted", "at": T0_DAYS - 100 + i, "countersigner": f"maintainer:p{i % 3}/a", "claimed": 2, "verified": 2} for i in range(8)]
    score, meets, detail = c.trust_score(entries, now_days=T0_DAYS)
    assert score == json.loads(json.dumps(v.trust_score(entries, now_days=T0_DAYS)))
    assert (meets, detail) == v.meets_floor(v.trust_score(entries, now_days=T0_DAYS))


def test_plaintext_listener_beyond_loopback_is_refused():
    with pytest.raises(ValueError):
        serve(Keystore(), "0.0.0.0:0")


def test_keystore_round_trip_and_permissions(tmp_path):
    ks = Keystore.generate([FINDER])
    path = tmp_path / "keys.json"
    ks.save(path)
    assert Keystore.load(path).public_keyring() == ks.public_keyring()
    os.chmod(path, 0o644)
    with pytest.raises(PermissionError):
        Keystore.load(path)
