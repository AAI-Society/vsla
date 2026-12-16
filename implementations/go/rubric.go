package main

// The trust rubric (spec/v1.0/trust-rubric.md, v1.3).

import (
	"math"
	"sort"
	"time"
)

type ScoredEntry struct {
	Outcome  string
	Vouched  bool
	At       time.Time // countersigned at, or the outcome log's integration time when committed
	Operator string    // name part of the countersigner keyid
	Claimed  *int
	Verified *int
}

type Floors struct {
	Score      float64
	MinEntries int
	MinSigners int
	MinAgeDays float64
}

var DefaultFloors = Floors{Score: 0.60, MinEntries: 5, MinSigners: 2, MinAgeDays: 30}

type ScoreResult struct {
	Score         float64
	N, A, M, O, X int
	AgeDays       float64
	P, B, S, C, R float64
	Disqualified  string
}

const (
	rubricW     = 50
	rubricAlpha = 0.25
)

var neutralOutcomes = map[string]bool{"duplicate": true, "withdrawn": true, "reproduced-unresolved": true}
var disqualifying = map[string]bool{"non-authoritative-release": true, "retracted": true, "ledger-fork": true}
var countedOutcomes = map[string]bool{"accepted": true, "rejected": true, "false-positive": true,
	"non-authoritative-release": true, "retracted": true, "ledger-fork": true}

func ageDays(tEval, at time.Time) float64 {
	d := tEval.Sub(at).Hours() / 24
	if d < 0 {
		return 0
	}
	return d
}

// TrustScore computes the rubric over entries that the caller has already filtered
// (countersignature verified under a pinned key, finder in the key chain, same track and family).
func TrustScore(entries []ScoredEntry, tEval time.Time) ScoreResult {
	var counted, vouches []ScoredEntry
	var r ScoreResult
	for _, e := range entries {
		if e.Vouched {
			vouches = append(vouches, e)
			continue
		}
		if disqualifying[e.Outcome] {
			r.X++
		}
		if countedOutcomes[e.Outcome] {
			counted = append(counted, e)
		}
	}
	sort.SliceStable(counted, func(i, j int) bool { return counted[i].At.Before(counted[j].At) })
	if len(counted) > 0 {
		r.AgeDays = ageDays(tEval, counted[0].At)
	}
	win := counted
	if len(win) > rubricW {
		win = win[len(win)-rubricW:]
	}
	r.N = len(win)
	ops := map[string]bool{}
	var sumDecay float64
	for _, e := range win {
		if e.Outcome == "accepted" {
			r.A++
		}
		if e.Outcome == "rejected" || e.Outcome == "false-positive" {
			sumDecay += math.Exp(-ageDays(tEval, e.At) / 30)
		}
		if e.Claimed != nil && e.Verified != nil && *e.Claimed > *e.Verified {
			r.O++
		}
		ops[e.Operator] = true
	}
	if len(win) > 0 {
		oldest := win[0].At
		for _, v := range vouches {
			if !v.At.Before(oldest) {
				ops[v.Operator] = true
			}
		}
	}
	r.M = len(ops)
	if r.N == 0 {
		r.Disqualified = "no counted entries"
		return r
	}
	n := float64(r.N)
	r.P = float64(r.A) / n
	r.B = math.Min(1, float64(r.M)/3)
	r.S = math.Min(1, r.AgeDays/90) * math.Min(1, n/10)
	r.C = math.Max(0, 1-2*float64(r.O)/n)
	r.R = math.Exp(-rubricAlpha * sumDecay / math.Max(1, n/10))
	if r.X > 0 {
		r.Disqualified = "disqualifying outcome on the key chain"
		return r
	}
	if float64(r.O)/n >= 0.5 {
		r.Disqualified = "over-claims in at least half the window"
		return r
	}
	r.Score = r.P * (0.5 + 0.2*r.B + 0.2*r.S + 0.1*r.C) * r.R
	return r
}
