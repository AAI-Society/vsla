#!/usr/bin/env python3
"""Reference primitives for the VSLA behaviour-drift profile (extensions/drift, draft v0.1).

This is a sketch that makes the profile's rules executable so they can be argued with; it is not a scanner. It calls
no model. It takes samples somebody else collected (a baseline captured when a deployment adopted a model, and a later
scan through the same deployment path) and does four things:

1. commits to them the way VSLA commits to a transcript (RFC 6962 Merkle tree over RFC 8785 leaves, bodies replaced by
   salted digests so a leaf of low-entropy clinical text cannot be brute-forced from its hash);
2. builds and signs the two statements the profile defines, `baseline` and `scan`, as DSSE envelopes;
3. checks a baseline the way `vsla_verify.verify()` checks a disclosure: each check is *external* or *structural*,
   and a malformed input fails a check instead of raising;
4. compares a scan with a baseline using tests whose error rates can be stated: a one-sided Fisher exact test per
   probe with Benjamini-Hochberg control across probes, a non-inferiority bound on the suite pass rate, and a
   label-free permutation test on outcome keys for probes that have no ground truth.

Standard library plus the primitives in vsla_verify.py; no new dependency.

CLI:  python tools/drift_reference.py compare baseline-samples.json scan-samples.json [--q 0.10] [--margin 0.02]
      where each file is {"<probe id>": [{"pass": true|false|null, "key": "<outcome key>"}, ...], ...}"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import random
import statistics
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vsla_verify as v  # noqa: E402

DRIFT_VERSION = "0.1"
BASELINE_PREDICATE = "https://vsla.dev/drift/baseline/v0"   # proposed; not registered
SCAN_PREDICATE = "https://vsla.dev/drift/scan/v0"           # proposed; not registered
COMMITMENT_PAYLOAD_TYPE = "application/vnd.vsla.drift-commitment+json"
SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema" / "drift-baseline-v0.schema.json"


# ----------------------------------------------------------------------------- statistics

def fisher_one_sided(old_pass: int, k_old: int, new_pass: int, k_new: int) -> float:
    """P(new passes <= observed | margins) under the hypergeometric null: the one-sided Fisher exact p-value for
    'the pass probability went down'. Exact, so it is valid at the small k a stored baseline has."""
    if not (0 <= old_pass <= k_old and 0 <= new_pass <= k_new) or k_old <= 0 or k_new <= 0:
        raise ValueError("counts out of range")
    total_pass = old_pass + new_pass
    n = k_old + k_new
    denom = math.comb(n, total_pass)
    lo = max(0, total_pass - k_old)
    return sum(math.comb(k_new, x) * math.comb(k_old, total_pass - x) for x in range(lo, new_pass + 1)) / denom


def min_attainable_p(k_old: int, k_new: int) -> float:
    """The smallest p the per-probe test can ever return: every baseline sample passed and every scan sample failed.
    A baseline's k fixes this for good, because the old model cannot be sampled again once it is retired."""
    return fisher_one_sided(k_old, k_old, 0, k_new)


def benjamini_hochberg(pvalues: list[float], q: float) -> list[bool]:
    """Step-up FDR control at level q. Returns one flag per input, in input order."""
    m = len(pvalues)
    order = sorted(range(m), key=lambda i: pvalues[i])
    cutoff = 0
    for rank, i in enumerate(order, start=1):
        if pvalues[i] <= q * rank / m:
            cutoff = rank
    flags = [False] * m
    for i in order[:cutoff]:
        flags[i] = True
    return flags


def noninferiority(diffs: list[float], margin: float, alpha: float = 0.05) -> dict[str, Any]:
    """One-sided lower confidence bound on the mean per-probe difference (new pass rate minus old), by the normal
    approximation over probes (the probe is the unit; samples within a probe are not independent draws of the suite).
    'non-inferior' means the bound is above -margin. Needs enough probes for the approximation; refuses under 30."""
    n = len(diffs)
    if n < 30:
        return {"n": n, "verdict": "insufficient-probes", "mean": statistics.fmean(diffs) if diffs else None, "lower": None}
    mean = statistics.fmean(diffs)
    se = statistics.stdev(diffs) / math.sqrt(n)
    lower = mean - statistics.NormalDist().inv_cdf(1 - alpha) * se
    return {"n": n, "mean": mean, "se": se, "lower": lower, "margin": margin,
            "verdict": "non-inferior" if lower > -margin else "not-shown"}


def total_variation(a: list[str], b: list[str]) -> float:
    keys = set(a) | set(b)
    return 0.5 * sum(abs(a.count(x) / len(a) - b.count(x) / len(b)) for x in keys)


def tv_permutation_test(old_keys: list[str], new_keys: list[str], *, n_perm: int = 2000, seed: int = 0) -> float:
    """Label-free test for probes with no ground truth: is the distribution of outcome keys (a canonical answer, a
    tool-call sequence hash, 'refusal', 'truncated') different? Monte Carlo permutation p-value, seeded so two
    parties compute the same number from the same samples."""
    if not old_keys or not new_keys:
        raise ValueError("empty sample")
    observed = total_variation(old_keys, new_keys)
    pooled = list(old_keys) + list(new_keys)
    rng = random.Random(seed)
    hits = 0
    for _ in range(n_perm):
        rng.shuffle(pooled)
        if total_variation(pooled[:len(old_keys)], pooled[len(old_keys):]) >= observed - 1e-12:
            hits += 1
    return (1 + hits) / (1 + n_perm)


def compare(baseline: dict[str, list[dict[str, Any]]], scan: dict[str, list[dict[str, Any]]], *, q: float = 0.10,
            margin: float = 0.02, alpha: float = 0.05, n_perm: int = 2000, seed: int = 0) -> dict[str, Any]:
    """Compare a scan with a baseline. Probes present in only one side are reported, never silently dropped: a probe
    that vanished between baseline and scan is how a regression gets hidden."""
    shared = sorted(set(baseline) & set(scan))
    graded, graded_p, diffs, ungraded, ungraded_p = [], [], [], [], []
    for pid in shared:
        old, new = baseline[pid], scan[pid]
        if all(s.get("pass") is not None for s in old + new):
            a, b = sum(bool(s["pass"]) for s in old), sum(bool(s["pass"]) for s in new)
            graded.append(pid)
            graded_p.append(fisher_one_sided(a, len(old), b, len(new)))
            diffs.append(b / len(new) - a / len(old))
        else:
            ungraded.append(pid)
            ungraded_p.append(tv_permutation_test([str(s.get("key")) for s in old], [str(s.get("key")) for s in new],
                                                  n_perm=n_perm, seed=seed))
    g_flags = benjamini_hochberg(graded_p, q) if graded_p else []
    u_flags = benjamini_hochberg(ungraded_p, q) if ungraded_p else []
    return {
        "probes": {"shared": len(shared), "baselineOnly": sorted(set(baseline) - set(scan)), "scanOnly": sorted(set(scan) - set(baseline))},
        "graded": {"count": len(graded), "regressed": [p for p, f in zip(graded, g_flags) if f],
                   "suite": noninferiority(diffs, margin, alpha)},
        "ungraded": {"count": len(ungraded), "changed": [p for p, f in zip(ungraded, u_flags) if f]},
        "policy": {"q": q, "margin": margin, "alpha": alpha, "nPerm": n_perm, "seed": seed},
    }


# ----------------------------------------------------------------------------- commitments

def leaf_key(salt: bytes, seq: int) -> bytes:
    """A key for one leaf, derived from the per-baseline salt. Opening a leaf to a third party means revealing its
    body and this key, never the salt: the salt would unlock every other leaf to enumeration."""
    if len(salt) < 16:
        raise ValueError("salt must be at least 16 bytes")
    return hmac.new(salt, b"vsla-drift-leaf:%d" % seq, hashlib.sha256).digest()


def salted_digest(key: bytes, body: bytes) -> dict[str, str]:
    """HMAC-SHA-256 of a body under a leaf key. A plain SHA-256 of a short clinical string can be recovered by
    enumeration; the keyed form cannot without the key."""
    if len(key) < 16:
        raise ValueError("key must be at least 16 bytes")
    return {"hmac-sha256": hmac.new(key, body, hashlib.sha256).hexdigest()}


def digest(obj: Any) -> dict[str, str]:
    return {"sha256": v.sha256_hex(v.canonical(obj))}


def sample_leaf(*, seq: int, probe: str, sample: int, salt: bytes, request: bytes, response: bytes, response_model: str,
                stop_reason: str, grade: bool | None, key: str, usage: dict[str, int] | None = None) -> dict[str, Any]:
    """One leaf per (probe, sample index). `responseModel` is what the endpoint said it served, per sample, because a
    router or a server-side fallback can answer one request in a hundred with a different model."""
    key_ = leaf_key(salt, seq)
    return {"seq": seq, "kind": "sample", "probe": probe, "sample": sample, "request": salted_digest(key_, request),
            "response": salted_digest(key_, response), "responseModel": response_model, "stopReason": stop_reason,
            "pass": grade, "key": key, **({"usage": usage} if usage else {})}


def measure_leaf(*, harness: dict[str, str], context_pack: dict[str, str], path: dict[str, str]) -> dict[str, Any]:
    return {"seq": 0, "kind": "measure", "harness": harness, "contextPack": context_pack, "path": path}


def make_commitment(*, probe_set: dict[str, str], k: int, context_pack: dict[str, str], path: dict[str, str],
                    committed_at: str, keyid: str, key: Any) -> dict[str, Any]:
    """Signed before the first sample is drawn: which probes, how many samples each, on which context pack and path.
    It turns 'the scanner dropped the samples it disliked' from invisible into a count mismatch (D4)."""
    body = {"driftVersion": DRIFT_VERSION, "probeSet": probe_set, "k": k, "contextPack": context_pack, "path": path,
            "committedAt": committed_at}
    return v.dsse_sign(body, COMMITMENT_PAYLOAD_TYPE, [(keyid, key)])


def baseline_statement(*, scanner: dict[str, Any], models: list[dict[str, Any]], path: dict[str, Any], context_pack: dict[str, Any],
                       probe_ids: list[str], k: int, sampling: dict[str, Any], leaves: list[dict[str, Any]], commitment: dict[str, Any],
                       started_at: str, finished_at: str, salted: bool = True) -> dict[str, Any]:
    predicate = {
        "driftVersion": DRIFT_VERSION, "kind": "baseline", "scanner": scanner, "mbom": {"models": models},
        "path": {**path, "digest": digest(path)}, "contextPack": context_pack,
        "probeSet": {"digest": digest(sorted(probe_ids)), "count": len(probe_ids), "commitment": {"sha256": v.statement_digest(commitment)}},
        "sampling": {"k": k, **sampling},
        "transcript": {"algorithm": "rfc6962-sha256", "root": v.merkle_root(v.transcript_leaves(leaves)), "leafCount": len(leaves), "salted": salted},
        "timestamps": {"startedAt": started_at, "finishedAt": finished_at},
    }
    subject = [{"name": f"deployment:{context_pack['name']}", "digest": {"sha256": digest({"path": predicate["path"]["digest"],
                "contextPack": context_pack["digest"], "models": models})["sha256"]}}]
    return {"_type": v.STATEMENT_TYPE, "subject": subject, "predicateType": BASELINE_PREDICATE, "predicate": predicate}


def scan_statement(*, baseline_envelope: dict[str, Any], scanner: dict[str, Any], models: list[dict[str, Any]], path: dict[str, Any],
                   context_pack: dict[str, Any], k: int, leaves: list[dict[str, Any]], result: dict[str, Any], started_at: str,
                   finished_at: str) -> dict[str, Any]:
    """A scan names the baseline it was compared with by digest and carries the comparison's policy and outcome, so a
    reader can recompute the outcome from the two sets of leaves."""
    predicate = {
        "driftVersion": DRIFT_VERSION, "kind": "scan", "scanner": scanner, "mbom": {"models": models},
        "path": {**path, "digest": digest(path)}, "contextPack": context_pack,
        "baseline": {"sha256": v.statement_digest(baseline_envelope)}, "sampling": {"k": k},
        "transcript": {"algorithm": "rfc6962-sha256", "root": v.merkle_root(v.transcript_leaves(leaves)), "leafCount": len(leaves), "salted": True},
        "result": {"policy": result["policy"], "regressed": digest(result["graded"]["regressed"]), "regressedCount": len(result["graded"]["regressed"]),
                   "changed": digest(result["ungraded"]["changed"]), "changedCount": len(result["ungraded"]["changed"]),
                   "suite": {x: result["graded"]["suite"].get(x) for x in ("n", "mean", "lower", "margin", "verdict")},
                   "baselineOnly": len(result["probes"]["baselineOnly"]), "scanOnly": len(result["probes"]["scanOnly"])},
        "timestamps": {"startedAt": started_at, "finishedAt": finished_at},
    }
    subject = [{"name": f"deployment:{context_pack['name']}", "digest": {"sha256": digest({"path": predicate["path"]["digest"],
                "contextPack": context_pack["digest"], "models": models})["sha256"]}}]
    return {"_type": v.STATEMENT_TYPE, "subject": subject, "predicateType": SCAN_PREDICATE, "predicate": predicate}


# ----------------------------------------------------------------------------- verification

def verify_baseline(envelope: dict[str, Any], keyring: v.Keyring, *, commitment: dict[str, Any] | None = None,
                    leaves: list[dict[str, Any]] | None = None, probe_ids: list[str] | None = None,
                    expected_path: dict[str, str] | None = None, expected_context_pack: dict[str, str] | None = None,
                    witness_leaves: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Checks D1..D7 of extensions/drift/design.md. Returns {"checks": [...], "level": 0|1|2}. Level 1 needs D1-D5;
    level 2 adds D6 (the path and context pack are the ones the reader expects) and D7 (a witness sampled the same
    probes through its own access while the model was still served). There is no level 3 for an API-served model."""
    checks: list[dict[str, Any]] = []

    def run(cid: str, level: int, kind: str, ok: bool, detail: str = "") -> bool:
        checks.append({"id": cid, "level": level, "kind": kind, "ok": bool(ok), "detail": detail})
        return bool(ok)

    pred: dict[str, Any] = {}
    try:
        stmt = v.canonical_payload(envelope)
        pred = stmt.get("predicate", {}) if isinstance(stmt.get("predicate"), dict) else {}
        schema_err = ""
        try:
            import jsonschema
            jsonschema.validate(pred, json.loads(SCHEMA_PATH.read_text()))
        except Exception as exc:  # a malformed predicate is a failed check, never an exception
            schema_err = str(exc).splitlines()[0][:160]
        ok1 = (envelope.get("payloadType") == v.PAYLOAD_TYPE and stmt.get("_type") == v.STATEMENT_TYPE
               and stmt.get("predicateType") == BASELINE_PREDICATE and not schema_err)
        run("D1", 1, "structural", ok1, schema_err or "canonical payload, predicate type and schema")
    except (ValueError, TypeError, KeyError) as exc:
        run("D1", 1, "structural", False, str(exc))

    scanner = pred.get("scanner", {}) if isinstance(pred.get("scanner"), dict) else {}
    hexkey = str(scanner.get("publicKey", "")).removeprefix("ed25519:")
    keyid = keyring.find("scanner", hexkey)
    finished = (pred.get("timestamps") or {}).get("finishedAt") if isinstance(pred.get("timestamps"), dict) else None
    pub = keyring.get(keyid, finished) if keyid else None
    run("D2", 1, "external", bool(pub is not None and v.verify_signature(envelope, keyid, pub, v.PAYLOAD_TYPE)),
        "a scanner: signature under a pinned key that is valid at finishedAt")

    # D3: the commitment was signed by the same key, before the run, over the same probe set, k, context pack and path
    ok3, why3 = False, "commitment not supplied"
    if commitment is not None:
        try:
            c = v.canonical_payload(commitment)
            ok3 = (pub is not None and v.verify_signature(commitment, keyid, pub, COMMITMENT_PAYLOAD_TYPE)
                   and v.statement_digest(commitment) == pred["probeSet"]["commitment"]["sha256"]
                   and c["probeSet"] == pred["probeSet"]["digest"] and c["k"] == pred["sampling"]["k"]
                   and c["contextPack"] == pred["contextPack"]["digest"] and c["path"] == pred["path"]["digest"]
                   and v._ts(c["committedAt"]) is not None and v._ts(c["committedAt"]) <= v._ts(pred["timestamps"]["startedAt"]))
            why3 = "commitment binds probe set, k, context pack and path, and predates the run"
        except (ValueError, TypeError, KeyError) as exc:
            why3 = f"malformed commitment: {exc}"
    run("D3", 1, "structural", ok3, why3)

    # D4: completeness against the commitment: exactly k samples for every committed probe, and nothing else
    ok4, why4 = False, "leaves or probe ids not supplied"
    if leaves is not None and probe_ids is not None:
        try:
            samples = [x for x in leaves if x.get("kind") == "sample"]
            seen = sorted((x["probe"], x["sample"]) for x in samples)
            want = sorted((p, i) for p in probe_ids for i in range(pred["sampling"]["k"]))
            ok4 = (v.merkle_root(v.transcript_leaves(leaves)) == pred["transcript"]["root"] and len(leaves) == pred["transcript"]["leafCount"]
                   and leaves[0].get("kind") == "measure" and digest(sorted(probe_ids)) == pred["probeSet"]["digest"] and seen == want)
            why4 = "root matches; one measure leaf; exactly k samples per committed probe" if ok4 else "root, probe set or per-probe sample count does not match the commitment"
        except (ValueError, TypeError, KeyError) as exc:
            why4 = f"malformed leaves: {exc}"
    run("D4", 1, "structural", ok4, why4)

    # D5: every sample was answered by a model the MBOM names (no silent fallback or router substitution)
    ok5, why5 = False, "leaves not supplied"
    if leaves is not None:
        try:
            named = {m["name"] for m in pred["mbom"]["models"]} | {m["version"] for m in pred["mbom"]["models"] if m.get("version")}
            stray = sorted({x["responseModel"] for x in leaves if x.get("kind") == "sample"} - named)
            ok5, why5 = not stray, ("every sample's responseModel is in the MBOM" if not stray else f"samples answered by models outside the MBOM: {stray}")
        except (TypeError, KeyError) as exc:
            why5 = f"malformed leaves or MBOM: {exc}"
    run("D5", 1, "structural", ok5, why5)

    # D6: the reader's own expectation of the deployment path and context pack
    ok6 = False
    try:
        ok6 = (expected_path is not None and expected_context_pack is not None and pred["path"]["digest"] == expected_path
               and pred["contextPack"]["digest"] == expected_context_pack and leaves is not None
               and leaves[0].get("path") == expected_path and leaves[0].get("contextPack") == expected_context_pack)
    except (TypeError, KeyError, IndexError):
        ok6 = False
    run("D6", 2, "external", ok6, "path and context pack digests equal the reader's expectation, in the statement and in leaf 0"
        if ok6 else "no expectation supplied, or the digests differ from it")

    # D7: a witness's own samples, drawn through its own access while the model was served, do not contradict the baseline
    ok7, why7 = False, "no witness samples: nobody but the scanner sampled this model on this path"
    if witness_leaves is not None and leaves is not None and probe_ids is not None:
        try:
            mine: dict[str, list[dict[str, Any]]] = {}
            theirs: dict[str, list[dict[str, Any]]] = {}
            for x in leaves:
                if x.get("kind") == "sample":
                    theirs.setdefault(x["probe"], []).append({"pass": x["pass"], "key": x["key"]})
            for x in witness_leaves:
                if x.get("kind") == "sample":
                    mine.setdefault(x["probe"], []).append({"pass": x["pass"], "key": x["key"]})
            cover = len(set(mine) & set(probe_ids)) / max(1, len(probe_ids))
            both = compare({p: theirs[p] for p in mine if p in theirs}, mine, q=0.10)
            other = compare(mine, {p: theirs[p] for p in mine if p in theirs}, q=0.10)
            disagree = len(both["graded"]["regressed"]) + len(other["graded"]["regressed"]) + len(both["ungraded"]["changed"])
            ok7 = cover >= 0.10 and disagree == 0
            why7 = f"witness covered {cover:.0%} of probes; {disagree} probes differ from the scanner's samples at q=0.10"
        except (ValueError, TypeError, KeyError) as exc:
            why7 = f"malformed witness samples: {exc}"
    run("D7", 2, "external", ok7, why7)

    level = 0
    for lv in (1, 2):
        if all(c["ok"] for c in checks if c["level"] == lv):
            level = lv
        else:
            break
    return {"checks": checks, "level": level, "failed": next((c["id"] for c in checks if not c["ok"]), None)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compare a drift scan with a stored baseline (extensions/drift, draft v0.1).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compare")
    c.add_argument("baseline")
    c.add_argument("scan")
    c.add_argument("--q", type=float, default=0.10)
    c.add_argument("--margin", type=float, default=0.02)
    c.add_argument("--seed", type=int, default=0)
    a = ap.parse_args(argv)
    out = compare(json.loads(Path(a.baseline).read_text()), json.loads(Path(a.scan).read_text()), q=a.q, margin=a.margin, seed=a.seed)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
