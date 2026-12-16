#!/usr/bin/env python3
"""Generate the negative test vectors of schema/negative/: statements and inputs that a conformant verifier MUST NOT
accept at the level they claim. Each vector is a descriptor (schema/negative/vectors.json: key-independent and
deterministic) plus, when this script runs, signed material built with fresh throwaway keys.

Run:  python tools/make_negative.py OUT_DIR              build the base examples and every vector into OUT_DIR
      python tools/make_negative.py --descriptors        print the descriptor list (the content of vectors.json)
      python tools/make_negative.py OUT_DIR --check      build, then verify each vector against its expectation (exit 1 on any miss)

OUT_DIR gets: base/ (the examples of tools/make_examples.py, fresh keys), vectors/<id>.dsse.json, vectors/<id>.keyring.json
and vectors/<id>.inputs.json (the verifier inputs: file paths relative to vectors/, plus options). Nothing signed here is
committed: the keys differ every run, which is why the committed file holds descriptors and not statements."""

from __future__ import annotations

import base64
import copy
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).parent))
import make_examples  # noqa: E402
import vsla_verify as v  # noqa: E402

T_EVAL_DAYS = datetime(2026, 10, 30, 14, 0, 0, tzinfo=UTC).timestamp() / 86400   # the examples' "now"
INTAKE = "https://cvd.example.org/mcp"
FINDER = "finder:agent:researcher-1"
SUPPORT = ("report", "leaves", "expectations", "ledger_entries", "reexecution", "receipt")
FILES = {"report": "report.json", "leaves": "leaves.json", "expectations": "expectations.json", "ledger_entries": "ledger.json",
         "reexecution": "reexecution.json", "receipt": None}   # receipt name depends on the base; ledger and reexecution depend on the track

# Each vector: what it violates, how it is built from a base example, and what a conformant verifier reports.
#   base      example statement (schema/examples name)
#   signing   pinned: ops applied, then signed by a fresh finder key the vector's keyring pins
#             unpinned: as pinned, but the signing key is not in the keyring
#             tampered: ops applied to the payload, the base signature kept
#             original: no ops; the base statement and keyring unchanged (the inputs are what is wrong)
#   ops       edits to the statement: {"op": "set"|"delete", "path": "predicate.a.b.0", "value": ...}
#   inputs    {"drop": [names], "set": {"expected_intake": ...}, "file_ops": {file: [ops]}, "ledger_head": n, "no_quote_verifier": true}
#   expect    verified level, and check ids that MUST be among the failed checks (others may fail too: a mutation can break several)
V = lambda id, title, violates, base, signing, expect, ops=(), inputs=None: {
    "id": id, "title": title, "violates": list(violates), "base": base, "signing": signing, "ops": list(ops), "inputs": inputs or {}, "expect": expect}
S = lambda path, value: {"op": "set", "path": path, "value": value}
D = lambda path: {"op": "delete", "path": path}

DESCRIPTORS: list[dict] = [
    V("NV-01", "Reproduction is not classified as a security failure", ["VSLA-F-5"], "finding-l1", "pinned", {"verified": 0, "fails": ["E6"]},
      [S("predicate.reproduction.securityFailure", False)]),
    V("NV-02", "Reproduction executor is a model, not code", ["VSLA-F-5"], "finding-l1", "pinned", {"verified": 0, "fails": ["E6"]},
      [S("predicate.reproduction.executor", "model")]),
    V("NV-03", "Reproduction revision differs from the subject revision", ["VSLA-F-2"], "finding-l1", "pinned", {"verified": 0, "fails": ["E3"]},
      [S("predicate.reproduction.revision", "0" * 40)]),
    V("NV-04", "claimedLevel is missing", ["VSLA-F-1", "VSLA-V-3"], "finding-l1", "pinned", {"verified": 0, "fails": ["E1"]},
      [D("predicate.claimedLevel")]),
    V("NV-05", "Self-hosted model with neither a weight digest nor unmeasured:true", ["VSLA-F-3"], "finding-l1", "pinned", {"verified": 0, "fails": ["E4"]},
      [S("predicate.mbom.models.0", {"role": "hunter", "provider": "local", "name": "m", "family": "local", "serving": "self-hosted"})]),
    V("NV-06", "Model without a serving mode", ["VSLA-F-13"], "finding-l1", "pinned", {"verified": 0, "fails": ["E4", "N1"]},
      [D("predicate.mbom.models.0.serving")]),
    V("NV-07", "Finder statement names no operator", ["VSLA-F-9"], "finding-l1", "pinned", {"verified": 0, "fails": ["I1"]},
      [D("predicate.finder.operator")]),
    V("NV-08", "Statement names no authorization basis", ["VSLA-F-19"], "finding-l1", "pinned", {"verified": 0, "fails": ["I1"]},
      [D("predicate.authorization")]),
    V("NV-09", "Signed by a key the verifier has not pinned", ["VSLA-V-1", "VSLA-F-8"], "finding-l1", "unpinned", {"verified": 0, "fails": ["E2", "I1"]}),
    V("NV-10", "Payload altered after signing", ["VSLA-P-2", "VSLA-V-1"], "finding-l1", "tampered", {"verified": 0, "fails": ["E2"]},
      [S("predicate.claimedLevel", 3)]),
    V("NV-11", "Patch: the project's suite does not pass", ["VSLA-F-6"], "patch-l1", "pinned", {"verified": 0, "fails": ["E6"]},
      [S("predicate.patch.suitePasses", False)]),
    V("NV-12", "Verify leaf disagrees with the reproduction section", ["VSLA-F-4"], "finding-l1", "original", {"verified": 0, "fails": ["E5"]},
      inputs={"file_ops": {"leaves": [S("7.exit", 0)]}}),
    V("NV-13", "L2 claim, ledger not supplied (a self-reported summary is not evidence)", ["VSLA-V-3", "VSLA-F-11"], "finding-l2", "original",
      {"verified": 1, "fails": ["I4"]}, inputs={"drop": ["ledger_entries"]}),
    V("NV-14", "L2 claim, ledger trimmed to three entries", ["VSLA-P-7", "VSLA-F-11"], "finding-l2", "original",
      {"verified": 1, "fails": ["I4"]}, inputs={"ledger_head": 3}),
    V("NV-15", "L2 claim, receiver has no expectations to compare the measured harness to", ["VSLA-V-6"], "finding-l2", "original",
      {"verified": 1, "fails": ["N2"]}, inputs={"drop": ["expectations"]}),
    V("NV-16", "L2 claim, statement names an intake other than the one the receiver represents", ["VSLA-F-10"], "finding-l2", "original",
      {"verified": 1, "fails": ["I2"]}, inputs={"set": {"expected_intake": "https://other.example/mcp"}}),
    V("NV-17", "L2 claim, nobody but the finder ran the test", ["VSLA-V-4", "VSLA-P-4"], "finding-l2", "original",
      {"verified": 1, "fails": ["E7"]}, inputs={"drop": ["reexecution", "receipt"]}),
    V("NV-18", "L3 claim, verifier has no environment adapter", ["VSLA-V-2", "VSLA-P-9"], "finding-l3", "original",
      {"verified": 2, "fails": ["N3", "I5"]}, inputs={"no_quote_verifier": True}),
    V("NV-19", "L3 claim, measurement is not on the receiver's allowlist", ["VSLA-V-6", "VSLA-P-8"], "finding-l3", "original",
      {"verified": 2, "fails": ["N3"]}, inputs={"file_ops": {"expectations": [S("measurements", [])]}}),
    V("NV-20", "Finding-track ledger presented for a Patch statement", ["VSLA-V-5"], "patch-l2", "original",
      {"verified": 1, "fails": ["I4"]}, inputs={"use_ledger": "ledger.json"}),
]


def apply_ops(doc, ops):
    for o in ops:
        parts = o["path"].split(".")
        cur = doc
        for p in parts[:-1]:
            cur = cur[int(p)] if isinstance(cur, list) else cur[p]
        key = int(parts[-1]) if isinstance(cur, list) else parts[-1]
        if o["op"] == "set":
            cur[key] = copy.deepcopy(o["value"])
        else:
            del cur[key]
    return doc


def _write(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=1, sort_keys=True) + "\n")


def build(out: Path) -> list[dict]:
    """Write base examples and every vector under `out`; returns the descriptors."""
    base = out / "base"
    make_examples.main(base)
    vec = out / "vectors"
    vec.mkdir(parents=True, exist_ok=True)
    for d in DESCRIPTORS:
        name = d["base"]
        patch = name.startswith("patch")
        env = json.loads((base / f"{name}.dsse.json").read_text())
        ring = json.loads((base / "keyring.json").read_text())
        inputs = {"files": {}, "options": {}}
        signing = d["signing"]
        if signing in ("pinned", "unpinned"):
            key = Ed25519PrivateKey.generate()
            pub = "ed25519:" + v.public_hex(key.public_key())
            if signing == "pinned":
                ring[FINDER] = pub
            stmt = v.envelope_payload(env)
            stmt["predicate"]["finder"]["publicKey"] = pub
            apply_ops(stmt, d["ops"])
            payload = v.canonical(stmt)
            env = {**env, "payload": base64.b64encode(payload).decode(),
                   "signatures": [{"keyid": FINDER, "sig": base64.b64encode(key.sign(v.pae(v.PAYLOAD_TYPE, payload))).decode()}]}
        elif signing == "tampered":
            stmt = v.envelope_payload(env)
            apply_ops(stmt, d["ops"])
            env = {**env, "payload": base64.b64encode(v.canonical(stmt)).decode()}      # signature left as it was
        files = {"report": "report.json", "leaves": "leaves.json", "expectations": "expectations.json",
                 "ledger_entries": d["inputs"].get("use_ledger", "ledger-patch.json" if patch else "ledger.json"),
                 "reexecution": "reexecution-patch.json" if patch else "reexecution.json"}
        if (base / f"{name}.receipt.dsse.json").exists():
            files["receipt"] = f"{name}.receipt.dsse.json"
        for drop in d["inputs"].get("drop", []):
            files.pop(drop, None)
        for fname, ops in d["inputs"].get("file_ops", {}).items():
            src = json.loads((base / files[fname]).read_text())
            new = f"{d['id']}.{fname}.json"
            _write(vec / new, apply_ops(src, ops))
            files[fname] = None
            inputs["files"][fname] = new
        if "ledger_head" in d["inputs"]:
            src = json.loads((base / files["ledger_entries"]).read_text())[: d["inputs"]["ledger_head"]]
            _write(vec / f"{d['id']}.ledger.json", src)
            files["ledger_entries"] = None
            inputs["files"]["ledger_entries"] = f"{d['id']}.ledger.json"
        for k, f in files.items():
            if f is not None:
                inputs["files"][k] = "../base/" + f
        inputs["options"] = {"expected_intake": d["inputs"].get("set", {}).get("expected_intake", INTAKE),
                             "no_quote_verifier": bool(d["inputs"].get("no_quote_verifier"))}
        _write(vec / f"{d['id']}.dsse.json", env)
        _write(vec / f"{d['id']}.keyring.json", ring)
        _write(vec / f"{d['id']}.inputs.json", inputs)
    return DESCRIPTORS


def run_vector(out: Path, d: dict):
    """Verify one built vector with the reference verifier; returns the Result."""
    vec = out / "vectors"
    inputs = json.loads((vec / f"{d['id']}.inputs.json").read_text())
    ring = v.Keyring.load(vec / f"{d['id']}.keyring.json")
    kw = {k: json.loads((vec / p).read_text()) for k, p in inputs["files"].items()}
    return v.verify(json.loads((vec / f"{d['id']}.dsse.json").read_text()), ring, now_days=T_EVAL_DAYS, expected_intake=inputs["options"]["expected_intake"],
                    quote_verifier=None if inputs["options"]["no_quote_verifier"] else v.signed_quote_verifier(ring), **kw)


def misses(out: Path, d: dict) -> list[str]:
    """Differences between a vector's expectation and what the verifier reports (empty when it behaves as required)."""
    res = run_vector(out, d)
    bad = []
    if res.verified != d["expect"]["verified"]:
        bad.append(f"verified L{res.verified}, expected L{d['expect']['verified']}")
    failed = {c.id for p in res.pillars.values() for c in p.checks if not c.ok}
    for cid in d["expect"].get("fails", []):
        if cid not in failed:
            bad.append(f"check {cid} did not fail (failed: {sorted(failed)})")
    return bad


def main(argv: list[str]) -> int:
    if argv[:1] == ["--descriptors"]:
        print(json.dumps({"vectors": DESCRIPTORS}, indent=1, sort_keys=True))
        return 0
    if not argv:
        print(__doc__)
        return 2
    out = Path(argv[0])
    build(out)
    print(f"wrote {len(DESCRIPTORS)} vectors to {out / 'vectors'}")
    if "--check" in argv[1:]:
        failed = {d["id"]: m for d in DESCRIPTORS if (m := misses(out, d))}
        for k, m in failed.items():
            print("MISS", k, "; ".join(m), file=sys.stderr)
        return 1 if failed else 0
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
