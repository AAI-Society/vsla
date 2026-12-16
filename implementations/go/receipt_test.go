package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

type rcWorld struct {
	f          *fx
	plPub      ed25519.PublicKey
	plPriv     ed25519.PrivateKey
	logPub     ed25519.PublicKey
	logPriv    ed25519.PrivateKey
	payloadDig string
}

func newRC(t *testing.T) *rcWorld {
	w := &rcWorld{f: newFx(t, "finding-l1.dsse.json")}
	w.plPub, w.plPriv = testKey(31)
	w.logPub, w.logPriv = testKey(32)
	w.f.keyset["platform:cvd.example.org"] = "ed25519:" + hex.EncodeToString(w.plPub)
	w.f.keyset["log:log.example.org"] = "ed25519:" + hex.EncodeToString(w.logPub)
	w.f.set("predicate.claimedLevel", 2.0)
	w.f.set("predicate.channel", map[string]interface{}{"intake": "https://cvd.example.org/mcp", "intakeKey": "ed25519:" + hex.EncodeToString(w.plPub), "declaredIn": "SECURITY.md"})
	payload, _ := Canonical(w.f.stmt)
	w.payloadDig = hexSHA(payload)
	return w
}

func (w *rcWorld) body(recv string) map[string]interface{} {
	re := exLoad(w.f.t, "reexecution.json").(map[string]interface{})
	return map[string]interface{}{"vslaVersion": "1.0", "statementDigest": w.payloadDig, "channel": "https://cvd.example.org/mcp", "receivedAt": recv, "reexecution": re}
}

func (w *rcWorld) receipt(body map[string]interface{}, keyid string, priv ed25519.PrivateKey) Opt {
	pl, _ := Canonical(body)
	return Opt{Present: true, V: signEnv(typeReceipt, pl, keyid, priv)}
}

func (w *rcWorld) timestampAnchor(body map[string]interface{}, integ string) map[string]interface{} {
	bb, _ := Canonical(body)
	rcpt := map[string]interface{}{"sha256": hexSHA(bb)}
	tb, _ := Canonical(map[string]interface{}{"log": "log.example.org", "entryId": "e1", "integratedTime": integ, "receipt": rcpt})
	sig := ed25519.Sign(w.logPriv, PAE(typeTimestamp, tb))
	return map[string]interface{}{"form": "signed-timestamp", "log": "log.example.org", "entryId": "e1", "integratedTime": integ, "receipt": rcpt, "signature": base64.StdEncoding.EncodeToString(sig)}
}

func (w *rcWorld) inclusionAnchor(body map[string]interface{}, integ string, n, idx int) map[string]interface{} {
	bb, _ := Canonical(body)
	var hs [][]byte
	for i := 0; i < n; i++ {
		if i == idx {
			hs = append(hs, leafHash(bb))
		} else {
			hs = append(hs, leafHash([]byte{byte(i)}))
		}
	}
	root := MerkleRootFromHashes(hs)
	var proof []interface{}
	for _, s := range InclusionProof(hs, idx) {
		proof = append(proof, []interface{}{s.Side, hex.EncodeToString(s.Hash)})
	}
	cp, _ := Canonical(map[string]interface{}{"log": "log.example.org", "treeSize": float64(n), "rootHash": hex.EncodeToString(root), "integratedTime": integ})
	sig := ed25519.Sign(w.logPriv, PAE(typeCheckpoint, cp))
	return map[string]interface{}{"form": "log-inclusion", "log": "log.example.org", "treeSize": float64(n), "rootHash": hex.EncodeToString(root), "leafIndex": float64(idx),
		"inclusionProof": proof, "integratedTime": integ, "checkpointSignature": base64.StdEncoding.EncodeToString(sig)}
}

func (w *rcWorld) run(rc Opt, mut func(*Inputs)) *Result {
	in := w.f.inputs()
	in.Receipt = rc
	in.Intake = "https://cvd.example.org/mcp"
	if mut != nil {
		mut(in)
	}
	return Verify(in)
}

func TestReceiptSatisfiesI3AndE7(t *testing.T) {
	w := newRC(t)
	rc := w.receipt(w.body("2026-10-30T14:05:00Z"), "platform:cvd.example.org", w.plPriv)
	r := w.run(rc, nil)
	if !checkOf(r, "I3").OK || !checkOf(r, "E7").OK || !checkOf(r, "I2").OK {
		t.Fatalf("I3=%s E7=%s I2=%s", checkOf(r, "I3").Detail, checkOf(r, "E7").Detail, checkOf(r, "I2").Detail)
	}
	if r.TEval != "2026-10-30T14:05:00Z" {
		t.Errorf("t_eval %s, want the receipt's receivedAt", r.TEval)
	}
}

func TestReceiptSignerStatementDigestChannelAndTimes(t *testing.T) {
	w := newRC(t)
	ok := w.body("2026-10-30T14:05:00Z")
	// receipt signed by the finder's pinned key (or by an unrelated pinned platform key) is not a receipt
	if r := w.run(w.receipt(ok, "finder:agent:researcher-1", w.f.priv), nil); checkOf(r, "I3").OK || checkOf(r, "E7").OK {
		t.Error("receipt under the finder key accepted")
	}
	otherPub, otherPriv := testKey(77)
	w.f.keyset["platform:other.example"] = "ed25519:" + hex.EncodeToString(otherPub)
	if r := w.run(w.receipt(ok, "platform:other.example", otherPriv), nil); checkOf(r, "I3").OK {
		t.Error("receipt from a different pinned platform accepted")
	}
	// wrong statement digest, wrong channel, receivedAt before finishedAt, receivedAt in the future
	b := w.body("2026-10-30T14:05:00Z")
	b["statementDigest"] = strings.Repeat("0", 64)
	if r := w.run(w.receipt(b, "platform:cvd.example.org", w.plPriv), nil); checkOf(r, "I3").OK {
		t.Error("receipt for another statement accepted")
	}
	b = w.body("2026-10-30T14:05:00Z")
	b["channel"] = "https://elsewhere.example/mcp"
	if r := w.run(w.receipt(b, "platform:cvd.example.org", w.plPriv), nil); checkOf(r, "I3").OK {
		t.Error("receipt for another channel accepted")
	}
	if r := w.run(w.receipt(w.body("2026-10-30T13:00:00Z"), "platform:cvd.example.org", w.plPriv), nil); checkOf(r, "I3").OK {
		t.Error("receivedAt before finishedAt accepted")
	}
	if r := w.run(w.receipt(w.body("2027-01-01T00:00:00Z"), "platform:cvd.example.org", w.plPriv), nil); checkOf(r, "I3").OK {
		t.Error("receivedAt in the future accepted")
	}
	// bad status / non-canonical payload
	b = w.body("2026-10-30T14:05:00Z")
	delete(b["reexecution"].(map[string]interface{}), "status")
	if r := w.run(w.receipt(b, "platform:cvd.example.org", w.plPriv), nil); checkOf(r, "I3").OK {
		t.Error("receipt without reexecution.status accepted")
	}
	pl := []byte(" " + string(mustCanonBytes(ok)))
	if r := w.run(Opt{Present: true, V: signEnv(typeReceipt, pl, "platform:cvd.example.org", w.plPriv)}, nil); checkOf(r, "I3").OK {
		t.Error("non-canonical receipt payload accepted")
	}
}

func mustCanonBytes(v interface{}) []byte { b, _ := Canonical(v); return b }

func TestReceiptNotMatchedOrWrongRevisionDoesNotSatisfyE7(t *testing.T) {
	w := newRC(t)
	for name, mut := range map[string]func(map[string]interface{}){
		"mismatched":       func(re map[string]interface{}) { re["status"] = "mismatched" },
		"not-applicable":   func(re map[string]interface{}) { re["status"] = "not-applicable" },
		"other revision":   func(re map[string]interface{}) { re["revision"] = "0000000000000000000000000000000000000000" },
		"no control":       func(re map[string]interface{}) { delete(re, "control") },
		"control failed":   func(re map[string]interface{}) { re["control"].(map[string]interface{})["passed"] = false },
		"did not touch":    func(re map[string]interface{}) { re["touchedSubject"] = false },
		"not a security f": func(re map[string]interface{}) { re["securityFailure"] = false },
		"other test": func(re map[string]interface{}) {
			re["testDigest"] = map[string]interface{}{"sha256": strings.Repeat("e", 64)}
		},
	} {
		b := w.body("2026-10-30T14:05:00Z")
		mut(b["reexecution"].(map[string]interface{}))
		r := w.run(w.receipt(b, "platform:cvd.example.org", w.plPriv), nil)
		if !checkOf(r, "I3").OK {
			t.Errorf("%s: I3 should still pass: %s", name, checkOf(r, "I3").Detail)
		}
		if checkOf(r, "E7").OK {
			t.Errorf("%s: E7 passed", name)
		}
	}
	// isolation policy
	b := w.body("2026-10-30T14:05:00Z")
	b["reexecution"].(map[string]interface{})["sandbox"].(map[string]interface{})["isolation"] = "container"
	rc := w.receipt(b, "platform:cvd.example.org", w.plPriv)
	if r := w.run(rc, nil); !checkOf(r, "E7").OK {
		t.Error("container isolation without a policy must pass")
	}
	if r := w.run(rc, func(in *Inputs) { in.RequireIsolation = "vm" }); checkOf(r, "E7").OK {
		t.Error("container isolation passed a vm policy")
	}
}

func TestAnchorForms(t *testing.T) {
	w := newRC(t)
	body := w.body("2026-10-30T14:05:00Z")
	// log-inclusion: verified, becomes t_eval, and satisfies require_anchor
	b := w.body("2026-10-30T14:05:00Z")
	b["anchor"] = w.inclusionAnchor(body, "2026-10-30T14:06:00Z", 7, 3)
	rc := w.receipt(b, "platform:cvd.example.org", w.plPriv)
	r := w.run(rc, func(in *Inputs) { in.RequireAnchor = true })
	if !checkOf(r, "I3").OK || r.TEval != "2026-10-30T14:06:00Z" || !checkOf(r, "E7").OK {
		t.Fatalf("inclusion anchor: %s tEval=%s", checkOf(r, "I3").Detail, r.TEval)
	}
	// anchor that commits to a different body
	b2 := w.body("2026-10-30T14:05:00Z")
	b2["channel"] = "https://cvd.example.org/mcp"
	b2["reexecution"].(map[string]interface{})["attempts"] = 2.0
	b2["anchor"] = w.inclusionAnchor(body, "2026-10-30T14:06:00Z", 7, 3)
	if r := w.run(w.receipt(b2, "platform:cvd.example.org", w.plPriv), nil); checkOf(r, "I3").OK {
		t.Error("anchor over another body accepted")
	}
	// integratedTime before receivedAt
	b3 := w.body("2026-10-30T14:05:00Z")
	b3["anchor"] = w.inclusionAnchor(body, "2026-10-30T14:04:00Z", 7, 3)
	if r := w.run(w.receipt(b3, "platform:cvd.example.org", w.plPriv), nil); checkOf(r, "I3").OK {
		t.Error("integratedTime before receivedAt accepted")
	}
	// signed-timestamp: fine without a policy, rejected for require_anchor unless explicitly accepted
	b4 := w.body("2026-10-30T14:05:00Z")
	b4["anchor"] = w.timestampAnchor(body, "2026-10-30T14:06:00Z")
	rc4 := w.receipt(b4, "platform:cvd.example.org", w.plPriv)
	if r := w.run(rc4, nil); !checkOf(r, "I3").OK {
		t.Errorf("timestamp anchor without policy: %s", checkOf(r, "I3").Detail)
	}
	if r := w.run(rc4, func(in *Inputs) { in.RequireAnchor = true }); checkOf(r, "I3").OK || checkOf(r, "E7").OK {
		t.Error("timestamp anchor satisfied require_anchor without explicit policy")
	}
	if r := w.run(rc4, func(in *Inputs) { in.RequireAnchor = true; in.AcceptTimestamp = true }); !checkOf(r, "I3").OK {
		t.Errorf("timestamp anchor with accept policy: %s", checkOf(r, "I3").Detail)
	}
	// no anchor at all under require_anchor
	if r := w.run(w.receipt(body, "platform:cvd.example.org", w.plPriv), func(in *Inputs) { in.RequireAnchor = true }); checkOf(r, "I3").OK || checkOf(r, "E7").OK {
		t.Error("unanchored receipt accepted under require_anchor")
	}
	// a forged anchor signature (wrong log key) is rejected
	b5 := w.body("2026-10-30T14:05:00Z")
	a := w.timestampAnchor(body, "2026-10-30T14:06:00Z")
	a["integratedTime"] = "2026-10-30T14:07:00Z"
	b5["anchor"] = a
	if r := w.run(w.receipt(b5, "platform:cvd.example.org", w.plPriv), nil); checkOf(r, "I3").OK {
		t.Error("anchor with altered integratedTime accepted")
	}
}

func TestKeyWindowOfPlatformKeyIsJudgedAtTEval(t *testing.T) {
	w := newRC(t)
	body := w.body("2026-10-30T14:05:00Z")
	b := w.body("2026-10-30T14:05:00Z")
	b["anchor"] = w.inclusionAnchor(body, "2026-10-30T14:06:00Z", 3, 1)
	rc := w.receipt(b, "platform:cvd.example.org", w.plPriv)
	// window closes after the anchor's time: still valid at t_eval
	w.f.keyset["platform:cvd.example.org"] = map[string]interface{}{"public": "ed25519:" + hex.EncodeToString(w.plPub), "revokedAt": "2026-10-30T14:30:00Z"}
	in := func(now string) *Inputs {
		i := w.f.inputs()
		i.Receipt, i.Intake, i.RequireAnchor = rc, "https://cvd.example.org/mcp", true
		i.Now = mustT(now)
		return i
	}
	if r := Verify(in("2026-10-30T14:10:00Z")); !checkOf(r, "I3").OK {
		t.Errorf("valid at the anchor time: %s", checkOf(r, "I3").Detail)
	}
	// verifying a year later gives the same answer, because t_eval is the anchor's integratedTime
	if r := Verify(in("2027-10-30T14:10:00Z")); !checkOf(r, "I3").OK {
		t.Errorf("a later clock changed the result: %s", checkOf(r, "I3").Detail)
	}
	// a window that closed before the anchor time fails
	w.f.keyset["platform:cvd.example.org"] = map[string]interface{}{"public": "ed25519:" + hex.EncodeToString(w.plPub), "revokedAt": "2026-10-30T14:00:30Z"}
	if r := Verify(in("2026-10-30T14:10:00Z")); checkOf(r, "I3").OK {
		t.Error("platform key outside its window at t_eval accepted")
	}
}
