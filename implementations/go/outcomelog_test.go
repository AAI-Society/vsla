package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func (w *ledgerWorld) outcomeLog(es []interface{}, skew time.Duration, logPriv ed25519.PrivateKey) map[string]interface{} {
	var leaves []interface{}
	var lb [][]byte
	for _, e := range es {
		cb, _ := Canonical(e)
		env, _ := ParseEnvelope(e)
		bv, _ := ParseStrict(env.Payload)
		at := mustT(gs(bv, "at")).Add(skew)
		l := map[string]interface{}{"finder": hexSHA([]byte(gs(bv, "finder"))), "track": gs(bv, "track"), "entry": hexSHA(cb), "integratedTime": fmtT(at)}
		leaves = append(leaves, l)
		c, _ := Canonical(l)
		lb = append(lb, c)
	}
	root := hex.EncodeToString(MerkleRoot(lb))
	cp, _ := Canonical(map[string]interface{}{"log": "log.example.org", "treeSize": float64(len(leaves)), "rootHash": root, "integratedTime": "2026-10-30T13:00:00Z"})
	return map[string]interface{}{"log": "log.example.org", "leaves": leaves, "treeSize": float64(len(leaves)), "rootHash": root,
		"integratedTime": "2026-10-30T13:00:00Z", "checkpointSignature": base64.StdEncoding.EncodeToString(ed25519.Sign(logPriv, PAE(typeCheckpoint, cp)))}
}

func TestOutcomeCommitmentsMakeOmissionVisibleAndDateEntries(t *testing.T) {
	w := newWorld(t)
	logPub, logPriv := testKey(41)
	w.f.keyset["log:log.example.org"] = "ed25519:" + hex.EncodeToString(logPub)
	es := w.goodEntries(w.finderID, "finding")
	run := func(ledger []interface{}, view map[string]interface{}, require bool) Check {
		w.f.set("predicate.history", map[string]interface{}{"ledger": "x", "root": ledgerRoot(ledger), "entries": float64(len(ledger)), "accepted": 8.0, "rejected": 0.0, "countersigners": 2.0, "score": 0.9, "floor": 0.6})
		in := w.f.inputs()
		in.Ledger = Opt{Present: true, V: ledger}
		if view != nil {
			in.OutcomeLog = Opt{Present: true, V: view}
		}
		in.RequireCommitments = require
		return checkOf(Verify(in), "I4")
	}
	view := w.outcomeLog(es, time.Hour, logPriv)
	if c := run(es, view, true); !c.OK {
		t.Fatalf("complete ledger with every commitment opened: %s", c.Detail)
	}
	// a trimmed ledger whose own history.root was recomputed: only the log exposes the omission
	if c := run(es[:6], nil, false); !c.OK {
		t.Logf("trimmed ledger without a log: %s", c.Detail)
	}
	if c := run(es[:7], view, false); c.OK || !strings.Contains(c.Detail, "ledger-fork") {
		t.Errorf("omitted committed entry not a ledger-fork: %s", c.Detail)
	}
	// required commitments: a missing log fails; entries without a commitment are dropped
	if c := run(es, nil, true); c.OK {
		t.Error("required commitments with no log passed")
	}
	partial := w.outcomeLog(es[:3], time.Hour, logPriv)
	if c := run(es, partial, true); c.OK {
		t.Error("entries without a commitment counted when commitments are required")
	}
	// committed entries are dated by the log, not by the countersigner: a log that integrated everything last week voids the age
	late := w.outcomeLog(es, 119*24*time.Hour, logPriv)
	if c := run(es, late, true); c.OK {
		t.Error("log integration time did not replace the countersigned time")
	}
	if c := run(es, late, false); c.OK {
		t.Error("committed entries are dated by the log even when commitments are not required")
	}
	// a forged checkpoint
	_, rogue := testKey(99)
	if c := run(es, w.outcomeLog(es, time.Hour, rogue), false); c.OK {
		t.Error("outcome log with a bad checkpoint signature accepted")
	}
	// a commitment under another track or another key is not this ledger's business
	other := w.goodEntries("ed25519:"+strings.Repeat("7", 64), "finding")
	both := append(append([]interface{}{}, es...), other...)
	if c := run(es, w.outcomeLog(both, time.Hour, logPriv), false); !c.OK {
		t.Errorf("another finder's commitments broke this ledger: %s", c.Detail)
	}
}
