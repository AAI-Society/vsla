#!/usr/bin/env python3
"""Regenerates every number in extensions/drift/experiment-protocol.md sections 6 and 9 (sample sizes, power, budget).

Exact binomial and hypergeometric arithmetic; standard library only. Run: python tools/drift_power.py
The point of the first table: a stored baseline's k is fixed for good once the old model is retired, and it bounds the
smallest per-probe p-value any later scan can reach, however many samples the scan draws from the new model."""

from __future__ import annotations

import math
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from drift_reference import fisher_one_sided, min_attainable_p  # noqa: E402


def binom_pmf(n: int, p: float) -> list[float]:
    return [math.comb(n, x) * p**x * (1 - p) ** (n - x) for x in range(n + 1)]


def probe_power(k_old: int, k_new: int, pi_old: float, pi_new: float, threshold: float) -> float:
    """P(one-sided Fisher p <= threshold) when baseline samples pass with pi_old and scan samples with pi_new."""
    po, pn = binom_pmf(k_old, pi_old), binom_pmf(k_new, pi_new)
    return sum(po[a] * pn[b] for a in range(k_old + 1) for b in range(k_new + 1)
               if fisher_one_sided(a, k_old, b, k_new) <= threshold)


def suite_probes(sd: float, margin: float, alpha: float = 0.05, power: float = 0.80) -> int:
    """Probes needed to show non-inferiority at `margin` when the true mean difference is zero and the per-probe
    difference has standard deviation `sd` (normal approximation, one-sided)."""
    z = statistics.NormalDist().inv_cdf
    return math.ceil(((z(1 - alpha) + z(power)) * sd / margin) ** 2)


def bh_first_threshold(m: int, q: float, r: int = 1) -> float:
    """The BH threshold the r-th smallest of m p-values must meet."""
    return q * r / m


PRICES = {"claude-opus-4-6": (5.0, 25.0), "claude-opus-5-5": (4.0, 20.0)}   # USD per million input, output tokens (provider model pages, 2026-12-04)
TOKENIZER_FACTOR = 1.35   # upper bound the provider's migration guide gives for the same text on the newer tokenizer


def call_cost(model: str, tin: int, tout: int, factor: float = 1.0) -> float:
    pin, pout = PRICES[model]
    return (tin * factor * pin + tout * factor * pout) / 1e6


def main() -> None:
    m, q = 400, 0.10
    print("## Smallest attainable per-probe p-value (all baseline samples pass, all scan samples fail)\n")
    print("| baseline k | scan k' | min p | clears BH at q=0.10, m=400 if it is the only regression (p <= 2.5e-4) | ... if 20 probes regress (p <= 5e-3) |")
    print("|---|---|---|---|---|")
    for k, kp in [(3, 3), (5, 5), (5, 20), (8, 8), (8, 24), (10, 10), (20, 20)]:
        p = min_attainable_p(k, kp)
        print(f"| {k} | {kp} | {p:.2e} | {'yes' if p <= bh_first_threshold(m, q, 1) else 'no'} | {'yes' if p <= bh_first_threshold(m, q, 20) else 'no'} |")

    print("\n## Per-probe power at threshold 5e-3 (BH, q=0.10, m=400, about 20 true regressions)\n")
    print("| baseline k | scan k' | 1.0 -> 0.0 | 1.0 -> 0.5 | 0.9 -> 0.5 | 0.9 -> 0.7 |")
    print("|---|---|---|---|---|---|")
    for k, kp in [(5, 5), (5, 20), (8, 8), (8, 24), (10, 10), (10, 30), (20, 20), (20, 60)]:
        row = [probe_power(k, kp, a, b, 5e-3) for a, b in [(1.0, 0.0), (1.0, 0.5), (0.9, 0.5), (0.9, 0.7)]]
        print(f"| {k} | {kp} | " + " | ".join(f"{x:.2f}" for x in row) + " |")

    print("\n## Probes per context pack to show suite non-inferiority (one-sided alpha 0.05, power 0.80, true difference 0)\n")
    print("| sd of per-probe difference | margin 0.02 | margin 0.05 |")
    print("|---|---|---|")
    for sd in (0.15, 0.25, 0.35):
        print(f"| {sd:.2f} | {suite_probes(sd, 0.02)} | {suite_probes(sd, 0.05)} |")

    print("\n## Phase 0 budget (assumptions in the protocol, section 9)\n")
    packs = 6                       # five single-turn packs and one agentic pack
    sentinel, k_sentinel = 100, 20  # per single-turn pack: the highest-risk probes, sampled deep
    coverage, k_coverage = 300, 8   # per single-turn pack: the rest, sampled broad
    tin, tout = 1500, 600           # single-turn packs: mean input and output tokens per call, output includes thinking
    episodes, k_agentic = 150, 8    # agentic pack: code-world episodes and samples per episode
    atin, atout = 12000, 3000       # agentic pack: tokens per episode, summed over turns
    single = (packs - 1) * (sentinel * k_sentinel + coverage * k_coverage)   # calls per arm, single-turn packs
    agentic = episodes * k_agentic                                           # calls per arm, agentic pack
    paired = (packs - 1) * sentinel * 30                                     # arm F: the sentinel tier again at k=30
    rows = []

    def arm(name: str, model: str, calls_single: int, calls_agentic: int, factor: float) -> None:
        c_single = calls_single * call_cost(model, tin, tout, factor)
        c_agentic = calls_agentic * call_cost(model, atin, atout, factor)
        rows.append((name, model, calls_single + calls_agentic, c_single + c_agentic, c_single))

    arm("A  baseline capture", "claude-opus-4-6", single, agentic, 1.0)
    arm("W  witness, 10% of arm A", "claude-opus-4-6", single // 10, agentic // 10, 1.0)
    arm("B  A/A repeat of the baseline", "claude-opus-4-6", single, agentic, 1.0)
    arm("C  scan, naive swap", "claude-opus-5-5", single, agentic, TOKENIZER_FACTOR)
    arm("D  scan, documented migration", "claude-opus-5-5", single, agentic, TOKENIZER_FACTOR)
    arm("E  seeded deviations, 3 strengths", "claude-opus-4-6", 3 * single, 3 * agentic, 1.0)
    arm("F  live paired, sentinel tier at k=30", "claude-opus-4-6", paired, 0, 1.0)
    arm("F' live paired, new model", "claude-opus-5-5", paired, 0, TOKENIZER_FACTOR)
    arm("G  adaptive top-up, 20% of arm C", "claude-opus-5-5", single // 5, agentic // 5, TOKENIZER_FACTOR)
    print("| arm | model | calls | USD |")
    print("|---|---|---|---|")
    for name, model, calls, cost, _ in rows:
        print(f"| {name} | {model} | {calls:,} | {cost:,.0f} |")
    total = sum(r[3] for r in rows)
    print(f"| **total** | | **{sum(r[2] for r in rows):,}** | **{total:,.0f}** |")
    print(f"\nWith a 30% contingency for retries, judge calls and reruns: {total * 1.3:,.0f} USD.")
    old_calls = sum(r[2] for r in rows if r[1] == "claude-opus-4-6")
    print(f"Calls that must finish before the old model is retired: {old_calls:,}.")
    batched = total - 0.5 * sum(r[4] for r in rows)
    print(f"\nIf every single-turn call goes through the provider's batch interface at its listed 50% discount and the "
          f"agentic pack does not: {batched:,.0f} USD, or {batched * 1.3:,.0f} with the same contingency.")
    print(f"If the token averages are twice the guess: {2 * total:,.0f} USD at list, {2 * total * 1.3:,.0f} with contingency.")

    print("\n## Upkeep per application per year (design.md, 'What it costs to keep')\n")
    per_call = call_cost("claude-opus-5-5", tin, tout)        # the model a deployment is on today; no tokenizer inflation
    capture = sentinel * k_sentinel + coverage * k_coverage     # one full capture of one single-turn context pack
    refresh = sentinel * k_sentinel                             # one refresh: the sentinel tier at its baseline k
    rebaselines, upgrades = 6, 2                                # context-pack changes and model upgrades per year (assumed)
    print("| item | calls | USD at list |")
    print("|---|---|---|")
    items = [("baseline on adoption, once", capture), (f"re-baseline on {rebaselines} context-pack changes", rebaselines * capture),
             (f"scan at {upgrades} model upgrades, with 20% top-up", int(upgrades * capture * 1.2))]
    fixed = sum(c for _, c in items)
    for name, calls in items:
        print(f"| {name} | {calls:,} | {calls * per_call:,.0f} |")
    for label, n in (("weekly", 52), ("monthly", 12)):
        print(f"| refresh, {label} | {n * refresh:,} | {n * refresh * per_call:,.0f} |")
    for label, n in (("weekly", 52), ("monthly", 12)):
        tot = (fixed + n * refresh) * per_call
        print(f"| **total with {label} refresh** | **{fixed + n * refresh:,}** | **{tot:,.0f}** (batched: {tot / 2:,.0f}; twenty applications: {20 * tot:,.0f}) |")


if __name__ == "__main__":
    main()
