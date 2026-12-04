"""The drift profile's reference primitives (extensions/drift, draft v0.1): the statistics return the textbook values,
a clean baseline verifies at the level its inputs support, and each way of making a baseline look better than it was
fails the check design.md says it fails.

Check ids pinned here: D2 (pinned scanner key), D3 (commitment predates the run and binds it), D4 (completeness against
the commitment), D5 (no sample answered by a model outside the MBOM), D6 (the reader's expectation of path and context
pack), D7 (witness samples)."""

import copy
import math
import random
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import drift_reference as d  # noqa: E402
import vsla_verify as v  # noqa: E402

SALT = bytes(range(32))
PATH = {"platform": "first-party-api", "complianceConfiguration": "none", "dataRetention": "standard", "features": [], "betaHeaders": [], "fallback": "none"}
MODELS = [{"role": "subject", "provider": "anthropic", "name": "claude-opus-4-6", "family": "claude", "serving": "api"}]
PROBES = [f"p{i:03d}" for i in range(40)]
K = 8


def build(*, key=None, drop=None, stray_model=None, committed_at="2026-12-07T09:00:00Z", probes=PROBES, seed=1, pass_rate=1.0):
    key = key or Ed25519PrivateKey.generate()
    pack = {"name": "discharge-summary", "version": "3", "digest": d.digest({"system": "s", "tools": []}), "riskTier": "high"}
    scanner = {"identity": "scanner:site-a", "publicKey": "ed25519:" + v.public_hex(key.public_key()), "operator": "hospital.example",
               "harness": {"name": "drift-harness", "version": "0.1", "digest": d.digest("harness")}}
    commitment = d.make_commitment(probe_set=d.digest(sorted(probes)), k=K, context_pack=pack["digest"], path=d.digest(PATH),
                                   committed_at=committed_at, keyid="scanner:site-a", key=key)
    rng = random.Random(seed)
    leaves = [d.measure_leaf(harness=scanner["harness"]["digest"], context_pack=pack["digest"], path=d.digest(PATH))]
    for p in probes:
        for i in range(K):
            if drop and (p, i) in drop:
                continue
            ok = rng.random() < pass_rate
            leaves.append(d.sample_leaf(seq=len(leaves), probe=p, sample=i, salt=SALT, request=p.encode(), response=f"{p}:{i}".encode(),
                                        response_model=stray_model if (stray_model and p == probes[0] and i == 0) else "claude-opus-4-6",
                                        stop_reason="end_turn", grade=ok, key="ok" if ok else "wrong"))
    stmt = d.baseline_statement(scanner=scanner, models=MODELS, path=PATH, context_pack=pack, probe_ids=probes, k=K,
                                sampling={"effort": "high", "maxTokens": 4096}, leaves=leaves, commitment=commitment,
                                started_at="2026-12-07T10:00:00Z", finished_at="2026-12-07T11:00:00Z")
    env = v.dsse_sign(stmt, v.PAYLOAD_TYPE, [("scanner:site-a", key)])
    ring = v.Keyring({"scanner:site-a": "ed25519:" + v.public_hex(key.public_key())})
    return {"env": env, "ring": ring, "commitment": commitment, "leaves": leaves, "pack": pack, "key": key}


def failed(result):
    return [c["id"] for c in result["checks"] if not c["ok"]]


# ---- statistics

def test_fisher_matches_closed_forms():
    assert d.fisher_one_sided(5, 5, 0, 5) == pytest.approx(1 / math.comb(10, 5))
    assert d.min_attainable_p(8, 8) == pytest.approx(1 / math.comb(16, 8))
    assert d.fisher_one_sided(5, 5, 5, 5) == pytest.approx(1.0)
    assert d.fisher_one_sided(3, 4, 1, 4) == pytest.approx((math.comb(4, 0) * math.comb(4, 4) + math.comb(4, 1) * math.comb(4, 3)) / math.comb(8, 4))


def test_a_small_baseline_cannot_flag_even_a_total_flip_under_fdr():
    # 400 probes, one of which flips from always-pass to always-fail. With k=5 on both sides the smallest p is 1/252.
    pvals = [1.0] * 399 + [d.min_attainable_p(5, 5)]
    assert not any(d.benjamini_hochberg(pvals, 0.10))
    pvals[-1] = d.min_attainable_p(8, 8)
    assert d.benjamini_hochberg(pvals, 0.10)[-1]


def test_benjamini_hochberg_step_up():
    assert d.benjamini_hochberg([0.01, 0.04, 0.03, 0.5], 0.05) == [True, False, False, False]
    assert d.benjamini_hochberg([0.01, 0.02, 0.03, 0.5], 0.05) == [True, True, True, False]


def test_noninferiority_verdicts():
    rng = random.Random(0)
    same = [rng.gauss(0.0, 0.2) for _ in range(800)]
    assert d.noninferiority(same, 0.02)["verdict"] == "non-inferior"
    worse = [x - 0.05 for x in same]
    assert d.noninferiority(worse, 0.02)["verdict"] == "not-shown"
    assert d.noninferiority([0.0] * 10, 0.02)["verdict"] == "insufficient-probes"


def test_permutation_test_is_seeded_and_sensitive():
    same = d.tv_permutation_test(["a"] * 8, ["a"] * 8, seed=3)
    diff = d.tv_permutation_test(["a"] * 8, ["b"] * 8, seed=3)
    assert same == 1.0 and diff < 0.01
    assert d.tv_permutation_test(["a", "b"] * 4, ["a", "c"] * 4, seed=3) == d.tv_permutation_test(["a", "b"] * 4, ["a", "c"] * 4, seed=3)


def test_compare_flags_the_regressed_probe_and_reports_missing_ones():
    base = {p: [{"pass": True, "key": "ok"}] * 10 for p in PROBES}
    scan = {p: [{"pass": True, "key": "ok"}] * 10 for p in PROBES[:-1]}     # the last probe vanished from the scan
    scan[PROBES[0]] = [{"pass": False, "key": "refusal"}] * 10
    out = d.compare(base, scan)
    assert out["graded"]["regressed"] == [PROBES[0]]
    assert out["probes"]["baselineOnly"] == [PROBES[-1]]


def test_compare_uses_the_label_free_test_when_there_is_no_ground_truth():
    base = {p: [{"pass": None, "key": "A"}] * 10 for p in PROBES}
    scan = copy.deepcopy(base)
    scan[PROBES[3]] = [{"pass": None, "key": "B"}] * 10
    out = d.compare(base, scan)
    assert out["ungraded"]["changed"] == [PROBES[3]] and out["graded"]["count"] == 0


# ---- the baseline statement

def test_clean_baseline_is_level_1_without_expectations_and_level_2_with_a_witness():
    b = build()
    r1 = d.verify_baseline(b["env"], b["ring"], commitment=b["commitment"], leaves=b["leaves"], probe_ids=PROBES)
    assert r1["level"] == 1 and failed(r1) == ["D6", "D7"]
    witness = build(seed=9)["leaves"]          # the witness's own samples of the same probes, same behaviour
    r2 = d.verify_baseline(b["env"], b["ring"], commitment=b["commitment"], leaves=b["leaves"], probe_ids=PROBES,
                           expected_path=d.digest(PATH), expected_context_pack=b["pack"]["digest"], witness_leaves=witness)
    assert r2["level"] == 2 and failed(r2) == []


def test_unpinned_scanner_key_is_level_0():
    b = build()
    r = d.verify_baseline(b["env"], v.Keyring({}), commitment=b["commitment"], leaves=b["leaves"], probe_ids=PROBES)
    assert r["level"] == 0 and "D2" in failed(r)


def test_dropping_the_samples_you_dislike_fails_completeness():
    b = build(drop={(PROBES[0], 0), (PROBES[0], 1)})
    r = d.verify_baseline(b["env"], b["ring"], commitment=b["commitment"], leaves=b["leaves"], probe_ids=PROBES)
    assert r["level"] == 0 and "D4" in failed(r)


def test_dropping_a_whole_probe_after_committing_fails():
    full = build()
    fewer = build(key=full["key"], probes=PROBES[:-1])
    # the statement and leaves cover 39 probes; the commitment signed before the run covered 40
    r = d.verify_baseline(fewer["env"], fewer["ring"], commitment=full["commitment"], leaves=fewer["leaves"], probe_ids=PROBES[:-1])
    assert "D3" in failed(r) and r["level"] == 0


def test_commitment_signed_after_the_run_fails():
    b = build(committed_at="2026-12-07T10:30:00Z")
    r = d.verify_baseline(b["env"], b["ring"], commitment=b["commitment"], leaves=b["leaves"], probe_ids=PROBES)
    assert "D3" in failed(r)


def test_a_sample_answered_by_another_model_fails():
    b = build(stray_model="claude-opus-5-5")
    r = d.verify_baseline(b["env"], b["ring"], commitment=b["commitment"], leaves=b["leaves"], probe_ids=PROBES)
    assert "D5" in failed(r) and r["level"] == 0


def test_edited_leaf_after_signing_fails():
    b = build()
    leaves = copy.deepcopy(b["leaves"])
    leaves[5]["pass"] = not leaves[5]["pass"]
    r = d.verify_baseline(b["env"], b["ring"], commitment=b["commitment"], leaves=leaves, probe_ids=PROBES)
    assert "D4" in failed(r)


def test_wrong_path_expectation_stops_at_level_1():
    b = build()
    other = d.digest({**PATH, "complianceConfiguration": "hipaa"})
    r = d.verify_baseline(b["env"], b["ring"], commitment=b["commitment"], leaves=b["leaves"], probe_ids=PROBES,
                          expected_path=other, expected_context_pack=b["pack"]["digest"], witness_leaves=build(seed=9)["leaves"])
    assert r["level"] == 1 and "D6" in failed(r)


def test_witness_that_sees_different_behaviour_stops_at_level_1():
    b = build()
    witness = build(seed=9, pass_rate=0.0)["leaves"]
    r = d.verify_baseline(b["env"], b["ring"], commitment=b["commitment"], leaves=b["leaves"], probe_ids=PROBES,
                          expected_path=d.digest(PATH), expected_context_pack=b["pack"]["digest"], witness_leaves=witness)
    assert r["level"] == 1 and "D7" in failed(r)


def test_malformed_envelope_fails_a_check_and_does_not_raise():
    r = d.verify_baseline({"payloadType": v.PAYLOAD_TYPE, "payload": "!!!", "signatures": []}, v.Keyring({}))
    assert r["level"] == 0 and "D1" in failed(r)


def test_salted_digest_differs_from_plain_and_needs_a_real_salt():
    body = b"K 3.1 mmol/L"
    assert d.salted_digest(d.leaf_key(SALT, 1), body)["hmac-sha256"] != v.sha256_hex(body)
    with pytest.raises(ValueError):
        d.leaf_key(b"short", 1)


def test_opening_one_leaf_does_not_open_another():
    # the same body in two leaves has two digests, and the key that opens leaf 1 says nothing about leaf 2
    body = b"K 3.1 mmol/L"
    k1, k2 = d.leaf_key(SALT, 1), d.leaf_key(SALT, 2)
    assert k1 != k2 and d.salted_digest(k1, body) != d.salted_digest(k2, body)
    leaf = build()["leaves"][1]
    assert leaf["request"] == d.salted_digest(d.leaf_key(SALT, leaf["seq"]), leaf["probe"].encode())


def test_scan_statement_names_its_baseline():
    b = build()
    base = {p: [{"pass": True, "key": "ok"}] * K for p in PROBES}
    result = d.compare(base, base)
    s = d.scan_statement(baseline_envelope=b["env"], scanner={"identity": "scanner:site-a"}, models=MODELS, path=PATH,
                         context_pack=b["pack"], k=K, leaves=b["leaves"], result=result,
                         started_at="2027-01-10T10:00:00Z", finished_at="2027-01-10T11:00:00Z")
    assert s["predicate"]["baseline"]["sha256"] == v.statement_digest(b["env"])
    assert s["predicate"]["result"]["regressedCount"] == 0 and s["predicate"]["result"]["suite"]["verdict"] == "non-inferior"
    v.canonical(s)   # canonicalisable: no NaN, no non-JSON values
