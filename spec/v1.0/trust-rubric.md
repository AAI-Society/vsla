# Trust rubric (v1.3)

A level is a floor; the **score** is a number within a level that lets a platform rank, route and rate-limit
finders, and that sets the L2 floor. The rubric is deliberately simple so that two platforms compute the same
number from the same ledger, and so that a finder can predict what will raise it. It will be gamed; the
defences are listed at the end, and the first version of this rubric was revised because it failed them.

## Inputs

From the finder's [trust ledger](provenance.md#trust-ledger) for the statement's track, **after the verifier has
dropped every outcome entry whose countersignature does not verify under a key it has pinned, every entry that names
a key outside the finder's successor chain, and every entry for another track or another [family](families.md)** ([VSLA-V-5](requirements.md)), over
a window of the last *W* counted entries **by countersigned `at`** (default `W = 50`), with every age measured from
the evaluation instant `t_eval` ([VSLA-V-7](requirements.md)):

| Symbol | Meaning |
|---|---|
| `n` | counted entries in the window: outcomes `accepted` (not `vouched`), `rejected`, `false-positive`, and the disqualifying outcomes. **Neutral** outcomes (`duplicate`, `withdrawn`, `reproduced-unresolved`) are excluded from the window entirely, so they can neither pump nor sink the score |
| `a` | outcomes `accepted` (a `vouched` entry is not an outcome and is in neither `n` nor `a`) |
| `r_i` | the age in days of each `rejected` or `false-positive` entry |
| `x` | outcomes `non-authoritative-release`, `retracted`, `ledger-fork` (disqualifying), counted over **every** verified entry on the finder's successor chain, not only the window: neither later volume nor time removes one |
| `m` | distinct pinned countersigning operators **in the window**, counted per operator, including maintainers who vouched: the name part of the keyid (`platform:acme.example` and `maintainer:acme.example` are one countersigner). A vouch counts when it is dated no earlier than the oldest entry in the window |
| `o` | over-claims: entries where `claimed > verified` |
| `age` | ledger age: days since the oldest counted entry **on the finder's successor chain for the track**, not since the oldest entry in the window. An entry older than the window still sets `age`, so a long clean record is not penalised for a recent window. Neutral outcomes and vouches are not counted entries and do not set it |

## Score

```
precision   P = a / n
breadth     B = min(1, m / 3)
seasoning   S = min(1, age / 90) · min(1, n / 10)
calibration C = max(0, 1 - 2·o / n)
recency     R = exp(-α · Σ_i exp(-r_i / 30) / max(1, n / 10)),   α = 1/4

score = 0 if x > 0 or o / n ≥ 1/2, else  P · (0.5 + 0.2·B + 0.2·S + 0.1·C) · R
```

What changed from v1.0 and why: duplicates no longer count as positives (a finder was able to farm them from public
cases); withdrawing is no longer penalised (it is the behaviour you want); recency sums every rejection with
decay instead of looking only at the most recent one (ten rejections last month are not one); calibration is
twice as steep and disqualifies at half the window (over-claiming every statement cost 0.1 before); and the
floors gained a hard age gate (two colluding keys and five entries were able to reach the floor on day zero).

What changed in v1.2 and why: recency is divided by `max(1, n/10)`, because one fresh rejection halved the score
whatever the history, so a single negative entry from any pinned platform dropped a finder with 49 acceptances to
0.49, below the floor, for about a week (T22); it now costs that finder about a tenth, while one rejection in five
entries costs what it did. And a vouch counts toward `m` only: it counted toward `n` but not `a`, so a maintainer
vouching for a finder *lowered* its precision.

What changed in v1.3 and why. **Recency is a smooth curve.** The capped form `1 - 0.5·min(1, ·)` had two edges: for a
record of ten entries or fewer one same-day rejection already hit the cap, so one rejection and ten gave the same
`R = 0.5`; and the cap made the first rejection cost as much as the penalty ever cost. `R = exp(-α·Σ/max(1, n/10))`
with `α = 1/4` never saturates and keeps v1.2's scaling by history size. For a record of up to ten entries one fresh
rejection gives `R = 0.78`, two give `0.61`, three `0.47`, ten `0.08`; for a record of fifty, one gives `0.95` and
ten give `0.61`. A strong short record survives one fresh rejection and not three; a borderline one (0.70) does not
survive one. Losing L2 on a single rejection is therefore a property of a thin or borderline record, by design, and
no longer of every record. **Disqualification is permanent for the key chain.** v1.2's 365-day lookback let a
`retracted` patch age out on the same key, which is the key the finder kept *because* it carries the good history.
A disqualifying outcome now holds for as long as that successor chain is presented. A finder that wants a fresh
start rotates to a key with no `successor` entry, which costs exactly what being new costs, and VSLA-P-17's
per-operator record covers that path. "Retroactive" in VSLA-P-15 then means what it says, and the lookback constant
is gone.

Revision of v1.3, same version number (issue 21: window age, neutral withdrawals, rounded floor checks; this revision covers the first item and the breadth window, nothing else in the issue). **Age is ledger age.** The rubric measured `age` from the oldest counted entry
in the 50-entry window, so a finder with a long clean record and a recent burst of cases (more than fifty entries in a
few days) had a window a few days old and an age near zero, which failed the 30-day gate and scored `S` near zero.
`age` now runs from the oldest counted entry on the finder's successor chain for the track, which is what
[the paper](../../paper/vsla.pdf) defines; `S` and the age gate use the same value. Every other term still reads the window.
**Breadth is read in the window, per operator.** A vouch counted toward `m` whatever its date; it now counts only when it
is dated no earlier than the oldest entry in the window, so `m` is the same set of operators the window shows. The
reference verifier's `trust_score` implements both and `tests/test_reference.py` pins them.

The constants are defaults, not measurements: the weights `0.5/0.2/0.2/0.1`, the 90 days, `m/3`, `n/10`, the 30-day
decay and `α` were chosen so that each demonstrated attack fails, and none has been fitted to data. With every gate
at its minimum and no rejection the score is about 0.77, so the 0.60 floor mostly decides through `R`. The pilots
publish the rubric inputs in aggregate so that the constants can be fitted. `rejected` and `false-positive` weigh
the same; a countersigner SHOULD NOT write `rejected` for a real issue a maintainer declines to fix (VSLA-P-13).

The shipped example ledger ([`schema/examples/ledger.json`](../../schema/examples/ledger.json)): 13 entries, of
which 2 duplicates are excluded, leaving `n = 11`; 10 accepted; 1 rejection 83 days ago; 3 pinned
countersigners; 138 days of history; 1 over-claim. `P = 0.909`, `B = 1`, `S = 1`, `C = 0.818`, `R = exp(-0.25 · e^(-83/30) / 1.1) = 0.986`:
`0.909 · (0.5 + 0.2 + 0.2 + 0.082) · 0.986 = 0.880`. The reference verifier and the examples agree on this
number to four places.

## Floors

| Floor | Default | Meaning |
|---|---|---|
| `l2_floor` | 0.60 | minimum score for the Identity pillar to reach L2 |
| `l2_min_entries` | 5 | a finder with fewer counted entries cannot reach L2, whatever its score |
| `l2_min_countersigners` | 2 | at least two distinct pinned countersigners |
| `l2_min_age_days` | 30 | ledger age (the oldest counted entry on the successor chain for the track) is at least this old; a hard gate, not a term in the score |

A platform publishes its floors and the countersigners it pins in its policy ([VSLA-P-5](requirements.md)).
A stricter platform is allowed to raise them; a platform is not allowed to lower `l2_min_entries` below 3 or `l2_min_age_days`
below 14.

## Bootstrapping

A new finder has no ledger and so no L2. That is intended: L2 is earned. The path is to disclose at L1 to
platforms that accept L1 (qudisclose does, into the `scheduled` lane with human review of the patch), collect
countersigned outcomes, and cross the floor after the age gate. A platform MAY let a maintainer vouch for a
finder (a countersigned `accepted` entry with `vouched: true`), which counts toward `m` and toward nothing
else, so a vouch can supply the second countersigner without lowering precision. An honest finder that discloses to a single platform has one countersigner and cannot reach L2 at that
platform until a maintainer countersigns directly or vouches; that is a cost of the two-countersigner floor,
and the spec accepts it rather than count self-countersigned entries twice.

## What the score is not

It is not a reputation market and it is not transferable: it belongs to a key, and a key belongs to one
finder run by one operator. A key is rotated with a signed `successor` entry (old and new keys sign; the new
key inherits the window) and revoked with a `revoke` entry signed by the operator; a platform that sees the
revocation stops counting statements dated after it ([VSLA-F-20](requirements.md)). It is not a prediction:
a level is evidence about *this* disclosure, and a high score says the finder has been right, not that it will
be. It is not a credential to present to a bounty program or a CNA: a ledger is only as good as the
countersigners the reader has pinned, and a reader who pins none should read it as L1.

## Known ways to game it, and what the rubric does about them

| Attack | Defence |
|---|---|
| Two colluding keys countersign each other | the verifier counts only pinned countersigners, per operator (V-5); the age gate |
| Presenting another finder's published ledger | entries name the finder key; a verifier drops the rest |
| Spending Finding history on the Patch track | ledgers are per track; a verifier drops entries for another track |
| Ordering a long history so rejections fall out of the window | the window is by countersigned `at`, which the finder cannot choose |
| Omitting a platform's negative entry on the next submission | the platform checks that every entry it countersigned is included, so the omission is a `ledger-fork` there; at any *other* platform it is caught only with outcome commitments (VSLA-P-18, V-8) |
| Rotating to a fresh key to shed history | a `successor` entry carries the history forward; a fresh key without one starts at zero, which is also where a disqualified key sits, so a platform tracks disqualifying outcomes per **operator** and treats a new key from a recently disqualified operator as known-bad rather than unknown (VSLA-P-17) |
| Burying a disqualifying outcome under 50 later entries, or waiting it out | disqualifying outcomes are read over every verified entry on the key chain and never age out; the only way to shed one is to shed the key and its history with it |
| A flood of same-day rejections scoring like one | recency does not saturate: every further rejection lowers `R` |
| Presenting a trimmed ledger to a platform that has never seen the finder | outcome commitments (VSLA-P-18): a verifier that pins an outcome log requires an opening for every commitment under the finder's key chain, whoever countersigned it |
| Verifying at a convenient time so a rejection has decayed | every age is measured from `t_eval`, which the anchor fixes |
| Farming `duplicate` against public cases | duplicates are neutral and excluded |
| Over-claiming L3 on every statement | disqualified at `o/n ≥ 1/2` |
| Aging a bad streak out with volume | recency sums decayed rejections; the window counts only non-neutral entries |
| A long honest run, then one harmful merge | `retracted` is disqualifying and retroactive (VSLA-P-15); the source-only scope rule (VSLA-F-18); a level never means "merge unread" |
| A platform that writes `false-positive` for a finder it dislikes | every negative outcome carries a signed reason; other platforms decide whether to pin that platform |
