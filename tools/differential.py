"""Run the Python reference verifier and the Go verifier on the same inputs and compare them check by check.

Inputs: the six examples (full inputs) and the twenty negative vectors, at the evaluation instant 2026-10-30T14:00:00Z.
Exit status 1 if the verified level differs anywhere; differences in individual checks are printed and are allowed only
where documented in implementations/go/README.md (KNOWN).

    python tools/differential.py [path-to-vslaverify]      # builds implementations/go/vslaverify when no path is given
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from vsla import verifier as v  # noqa: E402

NOW = "2026-10-30T14:00:00Z"
NOW_DAYS = datetime(2026, 10, 30, 14, tzinfo=UTC).timestamp() / 86400
# Documented differences in the individual checks (the verified level must still agree): vector -> check ids
KNOWN = {"NV-04": "all checks after E1 (the reference stops at E1)", "NV-09": "I1 (pinned by key id or by public key)"}


def load(p: Path) -> Any:
    return json.loads(p.read_text())


def checks(d: dict[str, Any]) -> dict[str, bool]:
    return {c["id"]: c["ok"] for p in d.get("pillars", {}).values() for c in p["checks"]
            if not (c["id"] == "E8" and "not applicable" in c["detail"])}


def run_go(binary: str, args: list[str]) -> dict[str, Any]:
    out = subprocess.run([binary, *args, "--now", NOW], capture_output=True, text=True)
    try:
        return json.loads(out.stdout)
    except ValueError:
        return {"error": (out.stdout + out.stderr)[:200]}


def run_ref(env: Path, ring_path: Path, no_quote: bool, **kw: Any) -> dict[str, Any]:
    ring = v.Keyring.load(ring_path)
    qv = None if no_quote else v.signed_quote_verifier(ring)
    return v.verify(load(env), ring, quote_verifier=qv, now_days=NOW_DAYS, **kw).to_dict()


def main() -> int:
    binary = sys.argv[1] if len(sys.argv) > 1 else None
    if binary is None:
        subprocess.run(["go", "build", "-o", "vslaverify", "."], cwd=ROOT / "implementations" / "go", check=True)
        binary = str(ROOT / "implementations" / "go" / "vslaverify")
    ex = ROOT / "schema" / "examples"
    rows: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for name in ["finding-l1", "finding-l2", "finding-l3", "patch-l1", "patch-l2", "patch-l3"]:
        patch = "patch" in name
        led = ex / ("ledger-patch.json" if patch else "ledger.json")
        rx = ex / ("reexecution-patch.json" if patch else "reexecution.json")
        rc = ex / f"{name}.receipt.dsse.json"
        kw: dict[str, Any] = dict(expectations=load(ex / "expectations.json"), report=load(ex / "report.json"), leaves=load(ex / "leaves.json"),
                                  ledger_entries=load(led), reexecution=load(rx), expected_intake="https://cvd.example.org/mcp",
                                  platform_key="platform:cvd.example.org", require_anchor=True)
        args = [str(ex / f"{name}.dsse.json"), "--keyring", str(ex / "keyring.json"), "--expectations", str(ex / "expectations.json"),
                "--report", str(ex / "report.json"), "--leaves", str(ex / "leaves.json"), "--ledger", str(led), "--reexec", str(rx),
                "--intake", "https://cvd.example.org/mcp", "--platform-key", "platform:cvd.example.org", "--require-anchor"]
        if rc.exists():
            kw["receipt"] = load(rc)
            args += ["--receipt", str(rc)]
        rows.append((name, run_ref(ex / f"{name}.dsse.json", ex / "keyring.json", False, **kw), run_go(binary, args)))
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, str(ROOT / "tools" / "make_negative.py"), tmp], check=True, capture_output=True)
        vd = Path(tmp) / "vectors"
        for i in range(1, 21):
            nv = f"NV-{i:02d}"
            inp = load(vd / f"{nv}.inputs.json")
            files, opts = inp["files"], inp["options"]
            kw = dict(expected_intake=opts.get("expected_intake"))
            args = [str(vd / f"{nv}.dsse.json"), "--keyring", str(vd / f"{nv}.keyring.json")]
            for key, flag, kwn in [("expectations", "--expectations", "expectations"), ("report", "--report", "report"), ("leaves", "--leaves", "leaves"),
                                   ("ledger_entries", "--ledger", "ledger_entries"), ("reexecution", "--reexec", "reexecution"), ("receipt", "--receipt", "receipt")]:
                if key in files:
                    p = (vd / files[key]).resolve()
                    kw[kwn] = load(p)
                    args += [flag, str(p)]
            if opts.get("expected_intake"):
                args += ["--intake", opts["expected_intake"]]
            if opts.get("no_quote_verifier"):
                args += ["--no-quote-verifier"]
            rows.append((nv, run_ref(vd / f"{nv}.dsse.json", vd / f"{nv}.keyring.json", bool(opts.get("no_quote_verifier")), **kw), run_go(binary, args)))
    level_bad, check_bad = 0, 0
    for name, r, g in rows:
        same_level = (r["claimed"], r["verified"]) == (g.get("claimed"), g.get("verified"))
        rc, gc = checks(r), checks(g)
        diff = sorted(k for k in set(rc) | set(gc) if rc.get(k) != gc.get(k))
        known = name in KNOWN and same_level
        level_bad += not same_level
        check_bad += bool(diff) and not known
        status = "SAME" if same_level and not diff else ("KNOWN: " + KNOWN[name]) if known and diff else f"DIFF {diff}" + (f" {g.get('error', '')}" if "error" in g else "")
        print(f"{name:12s} reference L{r['claimed']}->{r['verified']}  go L{g.get('claimed')}->{g.get('verified')}  {status}")
    print(f"verified level differs: {level_bad} of {len(rows)}; unexplained check differences: {check_bad}")
    return 1 if level_bad or check_bad else 0


if __name__ == "__main__":
    sys.exit(main())
