package main

import (
	"math"
	"os"
	"testing"
	"time"
)

func mustT(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

var tEvalT = mustT("2026-10-30T14:00:00Z")

func entry(outcome, op string, daysAgo float64) ScoredEntry {
	return ScoredEntry{Outcome: outcome, Operator: op, At: tEvalT.Add(-time.Duration(daysAgo * 24 * float64(time.Hour)))}
}

func near(a, b, eps float64) bool { return math.Abs(a-b) <= eps }

// The shipped example ledger: n=11, 10 accepted, 1 rejection 83 days ago, 3 countersigners,
// 138 days of history, 1 over-claim: P=0.909 B=1 S=1 C=0.818 score 0.880.
func TestTrustScoreSpecWorkedExample(t *testing.T) {
	var es []ScoredEntry
	ops := []string{"cvd.example.org", "example/libparse", "cvd.example.org", "acme/app", "cvd.example.org", "example/libparse", "cvd.example.org", "acme/app", "cvd.example.org", "cvd.example.org", "acme/app"}
	ages := []float64{138, 127, 105, 94, 83, 72, 61, 50, 29, 17, 6}
	for i := range ops {
		o := "accepted"
		if i == 4 {
			o = "rejected"
		}
		e := entry(o, ops[i], ages[i])
		c, v := 2, 2
		if o == "rejected" {
			c, v = 3, 1
		}
		e.Claimed, e.Verified = &c, &v
		es = append(es, e)
	}
	es = append(es, entry("duplicate", "cvd.example.org", 100), entry("duplicate", "example/libparse", 40))
	r := TrustScore(es, tEvalT)
	if r.N != 11 || r.A != 10 || r.M != 3 || r.O != 1 || r.X != 0 {
		t.Fatalf("inputs n=%d a=%d m=%d o=%d x=%d", r.N, r.A, r.M, r.O, r.X)
	}
	if !near(r.P, 0.909, 0.001) || r.B != 1 || r.S != 1 || !near(r.C, 0.818, 0.001) {
		t.Errorf("components P=%v B=%v S=%v C=%v", r.P, r.B, r.S, r.C)
	}
	if !near(r.Score, 0.880, 0.002) {
		t.Errorf("score %v, want about 0.880", r.Score)
	}
}

// The score the specification quotes for schema/examples/ledger.json is 0.8799 (history.score).
func TestTrustScoreExampleLedgerFile(t *testing.T) {
	b, err := os.ReadFile("../../schema/examples/ledger.json")
	if err != nil {
		t.Skip("example ledger not present")
	}
	v, err := ParseStrict(b)
	if err != nil {
		t.Fatal(err)
	}
	var es []ScoredEntry
	for _, raw := range v.([]interface{}) {
		e, _ := ParseEnvelope(raw)
		bv, _ := ParseStrict(e.Payload)
		se := ScoredEntry{Outcome: gs(bv, "outcome"), Vouched: gb(bv, "vouched"), At: mustT(gs(bv, "at"))}
		_, se.Operator = role(e.Signatures[0].KeyID)
		if c, ok := gn(bv, "claimed"); ok {
			ci := int(c)
			se.Claimed = &ci
		}
		if c, ok := gn(bv, "verified"); ok {
			ci := int(c)
			se.Verified = &ci
		}
		es = append(es, se)
	}
	r := TrustScore(es, tEvalT)
	if !near(r.Score, 0.8799, 0.00006) {
		t.Errorf("score %.5f, want 0.8799", r.Score)
	}
}

func TestTrustScoreRecencyCurve(t *testing.T) {
	// "For a record of up to ten entries one fresh rejection gives R = 0.78, two 0.61, three 0.47, ten 0.08;
	// for a record of fifty, one gives 0.95 and ten give 0.61."
	mk := func(n, rej int) []ScoredEntry {
		var es []ScoredEntry
		for i := 0; i < n; i++ {
			o := "accepted"
			if i < rej {
				o = "rejected"
			}
			es = append(es, entry(o, "op"+string(rune('a'+i%3)), 0))
		}
		return es
	}
	for _, c := range []struct {
		n, rej int
		want   float64
	}{{10, 1, 0.78}, {10, 2, 0.61}, {10, 3, 0.47}, {10, 10, 0.08}, {50, 1, 0.95}, {50, 10, 0.61}} {
		r := TrustScore(mk(c.n, c.rej), tEvalT)
		if !near(r.R, c.want, 0.006) {
			t.Errorf("n=%d rejected=%d: R=%.3f want about %.2f", c.n, c.rej, r.R, c.want)
		}
	}
}

func TestTrustScoreDisqualificationAndNeutrals(t *testing.T) {
	var base []ScoredEntry
	for i := 0; i < 12; i++ {
		base = append(base, entry("accepted", []string{"a", "b", "c"}[i%3], 200-float64(i)*10))
	}
	if r := TrustScore(base, tEvalT); r.Score <= 0.6 || r.X != 0 {
		t.Errorf("clean record scored %v", r.Score)
	}
	withNeutral := append(append([]ScoredEntry{}, base...), entry("duplicate", "a", 5), entry("withdrawn", "b", 3), entry("reproduced-unresolved", "c", 1))
	if a, b := TrustScore(base, tEvalT), TrustScore(withNeutral, tEvalT); a.Score != b.Score || a.N != b.N {
		t.Errorf("neutral outcomes moved the score: %v vs %v", a.Score, b.Score)
	}
	// a disqualifying outcome zeroes the score even when buried outside the window, and never ages out
	many := []ScoredEntry{entry("retracted", "a", 3000)}
	for i := 0; i < 80; i++ {
		many = append(many, entry("accepted", []string{"a", "b", "c"}[i%3], 200-float64(i)))
	}
	if r := TrustScore(many, tEvalT); r.X != 1 || r.Score != 0 || r.N != 50 {
		t.Errorf("buried retraction: x=%d score=%v n=%d", r.X, r.Score, r.N)
	}
	// over-claiming half the window disqualifies
	var oc []ScoredEntry
	for i := 0; i < 10; i++ {
		e := entry("accepted", []string{"a", "b", "c"}[i%3], 100-float64(i))
		c, v := 2, 2
		if i < 5 {
			c = 3
		}
		e.Claimed, e.Verified = &c, &v
		oc = append(oc, e)
	}
	if r := TrustScore(oc, tEvalT); r.Score != 0 || r.O != 5 {
		t.Errorf("over-claims: o=%d score=%v", r.O, r.Score)
	}
	if r := TrustScore(nil, tEvalT); r.Score != 0 || r.N != 0 {
		t.Errorf("empty ledger scored %v", r.Score)
	}
}

func TestTrustScoreWindowIsByCountersignedTime(t *testing.T) {
	var es []ScoredEntry
	es = append(es, entry("rejected", "a", 500))
	for i := 0; i < 60; i++ {
		es = append(es, entry("accepted", []string{"a", "b", "c"}[i%3], 300-float64(i)))
	}
	r1 := TrustScore(es, tEvalT)
	rev := make([]ScoredEntry, len(es))
	for i := range es {
		rev[len(es)-1-i] = es[i]
	}
	r2 := TrustScore(rev, tEvalT)
	if r1.Score != r2.Score || r1.N != 50 || r1.A != 50 {
		t.Errorf("window moved with presented order: %v %v n=%d a=%d", r1.Score, r2.Score, r1.N, r1.A)
	}
	if r1.AgeDays < 499 {
		t.Errorf("age %v should come from the oldest counted entry on the chain", r1.AgeDays)
	}
}

func TestTrustScoreVouchCountsTowardBreadthOnly(t *testing.T) {
	var es []ScoredEntry
	for i := 0; i < 10; i++ {
		es = append(es, entry("accepted", "a", 100-float64(i)))
	}
	r0 := TrustScore(es, tEvalT)
	v := entry("accepted", "maintainer-x", 5)
	v.Vouched = true
	r1 := TrustScore(append(append([]ScoredEntry{}, es...), v), tEvalT)
	if r1.N != r0.N || r1.A != r0.A || r1.M != r0.M+1 || r1.Score <= r0.Score {
		t.Errorf("vouch: n %d->%d a %d->%d m %d->%d score %v->%v", r0.N, r1.N, r0.A, r1.A, r0.M, r1.M, r0.Score, r1.Score)
	}
	old := entry("accepted", "maintainer-y", 500)
	old.Vouched = true
	if r2 := TrustScore(append(append([]ScoredEntry{}, es...), old), tEvalT); r2.M != r0.M {
		t.Errorf("stale vouch counted: m=%d", r2.M)
	}
}
