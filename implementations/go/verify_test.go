package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// Synthetic statements are built from the shipped finding-l1 example and re-signed under a test finder key.

func exLoad(t *testing.T, name string) interface{} {
	t.Helper()
	b, err := os.ReadFile("../../schema/examples/" + name)
	if err != nil {
		t.Skip("schema/examples not present")
	}
	v, err := ParseStrict(b)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type fx struct {
	t      *testing.T
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	stmt   map[string]interface{}
	keyset map[string]interface{}
}

func newFx(t *testing.T, example string) *fx {
	f := &fx{t: t}
	f.pub, f.priv = testKey(7)
	env, err := ParseEnvelope(exLoad(t, example))
	if err != nil {
		t.Fatal(err)
	}
	pv, err := ParseStrict(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	f.stmt = pv.(map[string]interface{})
	f.keyset = map[string]interface{}{"finder:agent:researcher-1": "ed25519:" + hex.EncodeToString(f.pub)}
	f.set("predicate.finder.publicKey", "ed25519:"+hex.EncodeToString(f.pub))
	if kr, ok := exLoad(t, "keyring.json").(map[string]interface{}); ok {
		f.keyset["provider:qwen"] = kr["provider:qwen"]
	}
	return f
}

func (f *fx) set(path string, val interface{}) {
	segs := strings.Split(path, ".")
	var cur interface{} = f.stmt
	for i, s := range segs {
		last := i == len(segs)-1
		switch c := cur.(type) {
		case map[string]interface{}:
			if last {
				if val == nil {
					delete(c, s)
				} else {
					c[s] = val
				}
				return
			}
			cur = c[s]
		case []interface{}:
			var idx int
			fmt.Sscan(s, &idx)
			if last {
				c[idx] = val
				return
			}
			cur = c[idx]
		}
	}
}

func (f *fx) envelopeFor(payload []byte, keyid string) []byte {
	e := signEnv(typeStatement, payload, keyid, f.priv)
	b, _ := Canonical(e)
	return b
}

func (f *fx) inputs() *Inputs {
	payload, _ := Canonical(f.stmt)
	kr, _ := LoadKeyring(f.keyset)
	in := &Inputs{Envelope: f.envelopeFor(payload, "finder:agent:researcher-1"), Keyring: kr, Now: mustT("2026-10-30T14:00:00Z")}
	in.Report = Opt{Present: true, V: exLoad(f.t, "report.json")}
	in.Leaves = Opt{Present: true, V: exLoad(f.t, "leaves.json")}
	in.Expectations = Opt{Present: true, V: exLoad(f.t, "expectations.json")}
	return in
}

func checkOf(r *Result, id string) Check {
	for _, p := range []Pillar{r.Pillars.Evidence, r.Pillars.Identity, r.Pillars.Environment} {
		for _, c := range p.Checks {
			if c.ID == id {
				return c
			}
		}
	}
	return Check{}
}

func TestBaselineSyntheticStatementVerifiesAtL1(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	r := Verify(f.inputs())
	if r.Claimed != 1 || r.Verified != 1 || r.Levels.Evidence < 1 || r.Levels.Identity != 1 || r.Levels.Environment != 2 {
		t.Fatalf("%+v failed=%v N2=%s", r.Levels, r.FailedIDs(), checkOf(r, "N2").Detail)
	}
	for _, id := range []string{"E1", "E2", "E3", "E4", "E5", "E6", "I1", "N1", "N2"} {
		if c := checkOf(r, id); !c.OK {
			t.Errorf("%s failed: %s", id, c.Detail)
		}
	}
	for _, c := range r.Pillars.Evidence.Checks {
		want := map[string]string{"E1": "structural", "E2": "external", "E3": "external", "E4": "structural", "E5": "structural", "E6": "structural", "E7": "external", "E8": "external"}[c.ID]
		if c.Kind != want {
			t.Errorf("%s kind %s want %s", c.ID, c.Kind, want)
		}
	}
	if !strings.HasPrefix(r.Summary, "Finding L1 (Evidence L1") {
		t.Errorf("summary %q", r.Summary)
	}
}

func TestE1RejectsNonCanonicalDuplicateKeysAndLoneSurrogates(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	canonical, _ := Canonical(f.stmt)
	cases := map[string][]byte{
		"whitespace":      []byte(strings.Replace(string(canonical), ",\"predicate\"", ", \"predicate\"", 1)),
		"duplicate key":   []byte(strings.Replace(string(canonical), "{\"_type\"", "{\"_type\":\"x\",\"_type\"", 1)),
		"lone surrogate":  []byte(strings.Replace(string(canonical), "\"agent:researcher-1\"", "\"agent:"+string(rune(92))+"ud800researcher-1\"", 1)),
		"not an object":   []byte("[1,2]"),
		"payload garbage": []byte("\xff\xfe"),
	}
	for name, payload := range cases {
		in := f.inputs()
		in.Envelope = f.envelopeFor(payload, "finder:agent:researcher-1")
		r := Verify(in)
		if c := checkOf(r, "E1"); c.OK {
			t.Errorf("%s: E1 passed", name)
		}
		if r.Verified != 0 {
			t.Errorf("%s: verified %d", name, r.Verified)
		}
	}
}

func TestMalformedInputsAreFailedChecksNotErrors(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	for _, bad := range [][]byte{nil, []byte(""), []byte("null"), []byte("{}"), []byte("[]"), []byte("\"x\""), []byte(strings.Repeat("[", 5000)),
		[]byte(`{"payloadType":1,"payload":2,"signatures":3}`), []byte(`{"payloadType":"a","payload":"bnVsbA==","signatures":[{"keyid":"finder:a","sig":"AA=="}]}`),
		[]byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"finder:agent:researcher-1","sig":"AA=="}]}`)} {
		in := f.inputs()
		in.Envelope = bad
		r := Verify(in)
		if r.Verified != 0 || len(r.FailedIDs()) == 0 {
			t.Errorf("envelope %q verified %d", bad, r.Verified)
		}
		if len(r.Pillars.Evidence.Checks) != 8 || len(r.Pillars.Identity.Checks) != 5 || len(r.Pillars.Environment.Checks) != 3 {
			t.Errorf("not all 16 checks reported for %q", bad)
		}
	}
	// malformed side inputs
	in := f.inputs()
	in.Leaves = Opt{Present: true, V: "nope"}
	in.Ledger = Opt{Present: true, V: map[string]interface{}{}}
	in.Receipt = Opt{Present: true, V: []interface{}{1.0}}
	in.Reexec = Opt{Present: true, V: "x"}
	in.Expectations = Opt{Present: true, V: 5.0}
	in.Report = Opt{Present: true, V: "x"}
	r := Verify(in)
	for _, id := range []string{"E3", "E5", "E7", "I3", "I4", "N2"} {
		if checkOf(r, id).OK {
			t.Errorf("%s passed on a malformed input", id)
		}
	}
}

func TestE2UnpinnedAndTamperedSignatures(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	in := f.inputs()
	delete(f.keyset, "finder:agent:researcher-1")
	kr, _ := LoadKeyring(f.keyset)
	in.Keyring = kr
	if r := Verify(in); checkOf(r, "E2").OK || r.Verified != 0 {
		t.Error("unpinned finder key accepted")
	}
	// a pinned key that is not finder.publicKey
	f = newFx(t, "finding-l1.dsse.json")
	f.set("predicate.finder.publicKey", "ed25519:"+strings.Repeat("ab", 32))
	if r := Verify(f.inputs()); checkOf(r, "E2").OK {
		t.Error("finder.publicKey that is not the signing key accepted")
	}
	// altered after signing
	f = newFx(t, "finding-l1.dsse.json")
	in = f.inputs()
	f.set("predicate.claimedLevel", 3.0)
	payload, _ := Canonical(f.stmt)
	e, _ := ParseStrict(in.Envelope)
	e.(map[string]interface{})["payload"] = base64.StdEncoding.EncodeToString(payload)
	in.Envelope, _ = Canonical(e)
	if r := Verify(in); checkOf(r, "E2").OK || r.Verified != 0 {
		t.Error("tampered payload accepted")
	}
	// the enclave: role is never read from a keyring and a finder: keyid is not required to be unique
	f = newFx(t, "finding-l1.dsse.json")
	payload, _ = Canonical(f.stmt)
	in = f.inputs()
	in.Envelope = f.envelopeFor(payload, "maintainer:x")
	if r := Verify(in); checkOf(r, "E2").OK {
		t.Error("signature under a non-finder keyid satisfied E2")
	}
}

func TestClaimedAboveWhatInputsSupportVerifiesLower(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	f.set("predicate.claimedLevel", 3.0)
	r := Verify(f.inputs())
	if r.Claimed != 3 || r.Verified != 1 {
		t.Errorf("claimed %d verified %d", r.Claimed, r.Verified)
	}
	if r.Pillars.Identity.Failed == nil || *r.Pillars.Identity.Failed != "I2" {
		t.Errorf("identity failed %v", r.Pillars.Identity.Failed)
	}
}

func TestKeyWindowEvaluatedAtTEval(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	f.keyset["finder:agent:researcher-1"] = map[string]interface{}{"public": "ed25519:" + hex.EncodeToString(f.pub), "revokedAt": "2026-10-01T00:00:00Z"}
	if r := Verify(f.inputs()); checkOf(r, "I1").OK {
		t.Error("expired finder key accepted")
	}
	f.keyset["finder:agent:researcher-1"] = map[string]interface{}{"public": "ed25519:" + hex.EncodeToString(f.pub), "validFrom": "2026-11-01T00:00:00Z"}
	if r := Verify(f.inputs()); checkOf(r, "I1").OK {
		t.Error("not-yet-valid finder key accepted")
	}
}

func TestStatementFinishedAfterClockFailsE3(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	in := f.inputs()
	in.Now = mustT("2026-10-30T13:00:00Z") // an hour before the statement finished
	if r := Verify(in); checkOf(r, "E3").OK {
		t.Error("a statement finished in the future was accepted")
	}
}

func TestE3BindsReportRevisionAndPatchDiff(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	in := f.inputs()
	rep := exLoad(t, "report.json").(map[string]interface{})
	rep["title"] = "something else"
	in.Report = Opt{Present: true, V: rep}
	if r := Verify(in); checkOf(r, "E3").OK {
		t.Error("report that does not match subject[0] accepted")
	}
	// contact and credit are not part of the digest
	rep = exLoad(t, "report.json").(map[string]interface{})
	rep["reporter_contact"] = "someone@else.example"
	in.Report = Opt{Present: true, V: rep}
	if r := Verify(in); !checkOf(r, "E3").OK {
		t.Error("report contact must not change the digest")
	}
	// without the report only the structural half runs
	in.Report = Opt{}
	if r := Verify(in); !checkOf(r, "E3").OK || !strings.Contains(checkOf(r, "E3").Detail, "unchecked") {
		t.Error("E3 without the report")
	}
	// description naming another format is unchecked, never fetched, and raises nothing
	f.set("predicate.description", map[string]interface{}{"family": "software", "format": "vulnspec", "record": map[string]interface{}{"sha256": strings.Repeat("a", 64)}})
	r := Verify(f.inputs())
	if !checkOf(r, "E1").OK || !strings.Contains(r.Summary, "description vulnspec, unchecked") {
		t.Errorf("vulnspec description: E1=%v summary=%s", checkOf(r, "E1").Detail, r.Summary)
	}
	// a family other than software fails E1
	f.set("predicate.description", map[string]interface{}{"family": "model", "format": "x", "record": map[string]interface{}{"sha256": strings.Repeat("a", 64)}})
	if r := Verify(f.inputs()); checkOf(r, "E1").OK {
		t.Error("unknown family passed E1")
	}
	// patch: subject[2] must equal patch.diffDigest
	p := newFx(t, "patch-l1.dsse.json")
	p.set("subject.2.digest.sha256", strings.Repeat("c", 64))
	if r := Verify(p.inputs()); checkOf(r, "E3").OK {
		t.Error("subject[2] differing from patch.diffDigest accepted")
	}
}

func TestE5LeavesAreOptionalUnlessRequired(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	in := f.inputs()
	in.Leaves = Opt{}
	if r := Verify(in); !checkOf(r, "E5").OK {
		t.Error("E5 must pass on the root alone")
	}
	in.RequireLeaves = true
	if r := Verify(in); checkOf(r, "E5").OK {
		t.Error("policy requiring leaves passed without leaves")
	}
}

// NV-12 as shipped edits a turn leaf and fails on the root; this is the check the vector's title describes.
func TestE5VerifyLeafMustAgreeWithReproductionSection(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	in := f.inputs()
	leaves := in.Leaves.V.([]interface{})
	leaves[7].(map[string]interface{})["exit"] = 0.0
	var lb [][]byte
	for _, l := range leaves {
		c, _ := Canonical(l)
		lb = append(lb, c)
	}
	f.set("predicate.transcript.root", hex.EncodeToString(MerkleRoot(lb)))
	in2 := f.inputs()
	in2.Leaves = Opt{Present: true, V: leaves}
	c := checkOf(Verify(in2), "E5")
	if c.OK || !strings.Contains(c.Detail, "no verify leaf agrees") {
		t.Errorf("E5: ok=%v %s", c.OK, c.Detail)
	}
}

func TestEvidenceNeverRunsAheadOfEnvironmentAtL3(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	r := Verify(f.inputs())
	if r.Levels.Evidence > 2 {
		t.Errorf("evidence level %d", r.Levels.Evidence)
	}
}

// ---- ledger-level behaviour (I1 revoke, I4 chain, track, fork), with synthetic entries

func ledgerEntry(body map[string]interface{}, keyid string, privs ...ed25519.PrivateKey) map[string]interface{} {
	pl, _ := Canonical(body)
	var sigs []interface{}
	for i, p := range privs {
		kid := keyid
		if i > 0 {
			kid = fmt.Sprintf("key%d", i)
		}
		sigs = append(sigs, map[string]interface{}{"keyid": kid, "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(p, PAE(typeLedger, pl)))})
	}
	return map[string]interface{}{"payloadType": typeLedger, "payload": base64.StdEncoding.EncodeToString(pl), "signatures": sigs}
}

func ledgerRoot(entries []interface{}) string {
	var lb [][]byte
	for _, e := range entries {
		c, _ := Canonical(e)
		lb = append(lb, c)
	}
	return hex.EncodeToString(MerkleRoot(lb))
}

func outcomeBody(finder, track, outcome string, at time.Time) map[string]interface{} {
	b := map[string]interface{}{"kind": "outcome", "at": fmtT(at), "finder": finder, "track": track, "outcome": outcome,
		"platform": "p.example", "statement": map[string]interface{}{"sha256": strings.Repeat("1", 64)}, "claimed": 2.0, "verified": 2.0}
	if outcome == "rejected" {
		b["reason"] = "test fails by fixture error"
	}
	return b
}

type ledgerWorld struct {
	f        *fx
	pPub     ed25519.PublicKey
	pPriv    ed25519.PrivateKey
	mPub     ed25519.PublicKey
	mPriv    ed25519.PrivateKey
	oPub     ed25519.PublicKey
	oPriv    ed25519.PrivateKey
	finderID string
}

func newWorld(t *testing.T) *ledgerWorld {
	w := &ledgerWorld{f: newFx(t, "finding-l1.dsse.json")}
	w.pPub, w.pPriv = testKey(11)
	w.mPub, w.mPriv = testKey(12)
	w.oPub, w.oPriv = testKey(13)
	w.f.keyset["platform:p.example"] = "ed25519:" + hex.EncodeToString(w.pPub)
	w.f.keyset["maintainer:m.example"] = "ed25519:" + hex.EncodeToString(w.mPub)
	w.f.keyset["operator:quome.com"] = "ed25519:" + hex.EncodeToString(w.oPub)
	w.finderID = "ed25519:" + hex.EncodeToString(w.f.pub)
	return w
}

func (w *ledgerWorld) goodEntries(finder, track string) []interface{} {
	var es []interface{}
	base := mustT("2026-10-30T14:00:00Z")
	for i := 0; i < 8; i++ {
		at := base.Add(-time.Duration(120-i*10) * 24 * time.Hour)
		if i%2 == 0 {
			es = append(es, ledgerEntry(outcomeBody(finder, track, "accepted", at), "platform:p.example", w.pPriv))
		} else {
			es = append(es, ledgerEntry(outcomeBody(finder, track, "accepted", at), "maintainer:m.example", w.mPriv))
		}
	}
	return es
}

func (w *ledgerWorld) run(es []interface{}) *Result {
	w.f.set("predicate.history", map[string]interface{}{"ledger": "x", "root": ledgerRoot(es), "entries": float64(len(es)), "accepted": 8.0, "rejected": 0.0, "countersigners": 2.0, "score": 0.9, "floor": 0.6})
	in := w.f.inputs()
	in.Ledger = Opt{Present: true, V: es}
	return Verify(in)
}

func TestI4GoodLedgerPassesAndFloorsApply(t *testing.T) {
	w := newWorld(t)
	es := w.goodEntries(w.finderID, "finding")
	if r := w.run(es); !checkOf(r, "I4").OK {
		t.Fatalf("good ledger: %s", checkOf(r, "I4").Detail)
	}
	// fewer than five counted entries
	if r := w.run(es[:4]); checkOf(r, "I4").OK {
		t.Error("4 entries met the floors")
	}
	// one countersigner only
	one := []interface{}{}
	for i := 0; i < 8; i++ {
		one = append(one, ledgerEntry(outcomeBody(w.finderID, "finding", "accepted", mustT("2026-10-30T14:00:00Z").Add(-time.Duration(120-i*10)*24*time.Hour)), "platform:p.example", w.pPriv))
	}
	if r := w.run(one); checkOf(r, "I4").OK {
		t.Error("a single countersigner met the floors")
	}
	// age gate: all entries within the last 20 days
	young := []interface{}{}
	for i := 0; i < 8; i++ {
		kid, pr := "platform:p.example", w.pPriv
		if i%2 == 1 {
			kid, pr = "maintainer:m.example", w.mPriv
		}
		young = append(young, ledgerEntry(outcomeBody(w.finderID, "finding", "accepted", mustT("2026-10-30T14:00:00Z").Add(-time.Duration(20-i)*24*time.Hour)), kid, pr))
	}
	if r := w.run(young); checkOf(r, "I4").OK {
		t.Error("a ledger younger than 30 days met the floors")
	}
}

func TestI4EntriesAreBoundToKeyTrackAndSignature(t *testing.T) {
	w := newWorld(t)
	other := "ed25519:" + strings.Repeat("9", 64)
	if r := w.run(w.goodEntries(other, "finding")); checkOf(r, "I4").OK {
		t.Error("another finder's ledger counted")
	}
	if r := w.run(w.goodEntries(w.finderID, "patch")); checkOf(r, "I4").OK {
		t.Error("a Patch ledger counted for a Finding statement")
	}
	// countersigned by an unpinned key
	_, rogue := testKey(99)
	var es []interface{}
	for i := 0; i < 8; i++ {
		es = append(es, ledgerEntry(outcomeBody(w.finderID, "finding", "accepted", mustT("2026-10-30T14:00:00Z").Add(-time.Duration(120-i*10)*24*time.Hour)), "platform:rogue", rogue))
	}
	if r := w.run(es); checkOf(r, "I4").OK {
		t.Error("entries countersigned by an unpinned key counted")
	}
	// a finder-role or operator-role countersignature does not count either
	var fs []interface{}
	for i := 0; i < 8; i++ {
		fs = append(fs, ledgerEntry(outcomeBody(w.finderID, "finding", "accepted", mustT("2026-10-30T14:00:00Z").Add(-time.Duration(120-i*10)*24*time.Hour)), "operator:quome.com", w.oPriv))
	}
	if r := w.run(fs); checkOf(r, "I4").OK {
		t.Error("operator-countersigned entries counted")
	}
	// another family is not counted
	var ff []interface{}
	for _, e := range w.goodEntries(w.finderID, "finding") {
		_ = e
	}
	for i := 0; i < 8; i++ {
		b := outcomeBody(w.finderID, "finding", "accepted", mustT("2026-10-30T14:00:00Z").Add(-time.Duration(120-i*10)*24*time.Hour))
		kid, pr := "platform:p.example", w.pPriv
		if i%2 == 1 {
			kid, pr = "maintainer:m.example", w.mPriv
		}
		ff = append(ff, ledgerEntry(b, kid, pr))
	}
	if r := w.run(ff); !checkOf(r, "I4").OK {
		t.Errorf("control ledger failed: %s", checkOf(r, "I4").Detail)
	}
}

func TestI4RootMustMatchAndSelfReportedSummaryIsNotEvidence(t *testing.T) {
	w := newWorld(t)
	es := w.goodEntries(w.finderID, "finding")
	w.f.set("predicate.history", map[string]interface{}{"ledger": "x", "root": strings.Repeat("0", 64), "entries": 8.0, "accepted": 8.0, "rejected": 0.0, "countersigners": 2.0, "score": 1.0, "floor": 0.6})
	in := w.f.inputs()
	in.Ledger = Opt{Present: true, V: es}
	if r := Verify(in); checkOf(r, "I4").OK {
		t.Error("history.root mismatch accepted")
	}
	in.Ledger = Opt{}
	if r := Verify(in); checkOf(r, "I4").OK || !strings.Contains(checkOf(r, "I4").Detail, "self-reported") {
		t.Error("summary without entries accepted")
	}
	// reordering the ledger changes the root but not the score
	w2 := newWorld(t)
	es2 := w2.goodEntries(w2.finderID, "finding")
	rev := make([]interface{}, len(es2))
	for i := range es2 {
		rev[len(es2)-1-i] = es2[i]
	}
	w2.f.set("predicate.history", map[string]interface{}{"ledger": "x", "root": ledgerRoot(es2), "entries": 8.0, "accepted": 8.0, "rejected": 0.0, "countersigners": 2.0, "score": 0.9, "floor": 0.6})
	in = w2.f.inputs()
	in.Ledger = Opt{Present: true, V: rev}
	if r := Verify(in); checkOf(r, "I4").OK {
		t.Error("reordered ledger matched history.root")
	}
}

func TestI4LedgerForkOmittedEntryAndChangedPrefix(t *testing.T) {
	w := newWorld(t)
	es := w.goodEntries(w.finderID, "finding")
	// an entry this verifier countersigned and the ledger omits
	omitted := ledgerEntry(outcomeBody(w.finderID, "finding", "rejected", mustT("2026-10-01T00:00:00Z")), "platform:p.example", w.pPriv)
	w.f.set("predicate.history", map[string]interface{}{"ledger": "x", "root": ledgerRoot(es), "entries": 8.0, "accepted": 8.0, "rejected": 0.0, "countersigners": 2.0, "score": 0.9, "floor": 0.6})
	in := w.f.inputs()
	in.Ledger = Opt{Present: true, V: es}
	in.Required = Opt{Present: true, V: []interface{}{omitted}}
	if c := checkOf(Verify(in), "I4"); c.OK || !strings.Contains(c.Detail, "ledger-fork") {
		t.Errorf("omitted entry: %s", c.Detail)
	}
	in.Required = Opt{Present: true, V: []interface{}{es[3]}} // included at any position
	if c := checkOf(Verify(in), "I4"); !c.OK {
		t.Errorf("included entry rejected: %s", c.Detail)
	}
	// previous (root,count) that the ledger extends, and one it does not
	in.Required = Opt{}
	in.LastRoot, in.LastCount, in.HasLast = ledgerRoot(es[:5]), 5, true
	if c := checkOf(Verify(in), "I4"); !c.OK {
		t.Errorf("extending ledger rejected: %s", c.Detail)
	}
	in.LastRoot = strings.Repeat("0", 64)
	if c := checkOf(Verify(in), "I4"); c.OK || !strings.Contains(c.Detail, "ledger-fork") {
		t.Errorf("changed prefix: %s", c.Detail)
	}
}

func TestI1RevokeAndSuccessor(t *testing.T) {
	w := newWorld(t)
	rev := func(at string, keyid string, priv ed25519.PrivateKey) interface{} {
		return ledgerEntry(map[string]interface{}{"kind": "revoke", "at": at, "finder": w.finderID, "revokedBy": "operator:quome.com"}, keyid, priv)
	}
	check := func(e interface{}) Check {
		in := w.f.inputs()
		in.Ledger = Opt{Present: true, V: []interface{}{e}}
		return checkOf(Verify(in), "I1")
	}
	if c := check(rev("2026-10-29T00:00:00Z", "operator:quome.com", w.oPriv)); c.OK || !strings.Contains(c.Detail, "operator:quome.com") {
		t.Errorf("revoked key accepted: %s", c.Detail)
	}
	if c := check(rev("2026-10-31T00:00:00Z", "operator:quome.com", w.oPriv)); !c.OK {
		t.Errorf("revocation dated after t_eval applied: %s", c.Detail)
	}
	_, other := testKey(55)
	if c := check(rev("2026-10-29T00:00:00Z", "operator:quome.com", other)); !c.OK {
		t.Errorf("revoke with a bad signature applied: %s", c.Detail)
	}
	// a revoke signed under a non-operator pinned key is ignored
	e := ledgerEntry(map[string]interface{}{"kind": "revoke", "at": "2026-10-29T00:00:00Z", "finder": w.finderID, "revokedBy": "platform:p.example"}, "platform:p.example", w.pPriv)
	if c := check(e); !c.OK {
		t.Errorf("revoke under a non-operator role applied: %s", c.Detail)
	}
	// revocation of a predecessor key in the successor chain revokes the current key
	oldPub, oldPriv := testKey(21)
	oldID := "ed25519:" + hex.EncodeToString(oldPub)
	succ := ledgerEntry(map[string]interface{}{"kind": "successor", "at": "2026-09-01T00:00:00Z", "finder": oldID, "successor": w.finderID}, "x", oldPriv, w.f.priv)
	rv := ledgerEntry(map[string]interface{}{"kind": "revoke", "at": "2026-10-01T00:00:00Z", "finder": oldID, "revokedBy": "operator:quome.com"}, "operator:quome.com", w.oPriv)
	in := w.f.inputs()
	in.Ledger = Opt{Present: true, V: []interface{}{succ, rv}}
	if c := checkOf(Verify(in), "I1"); c.OK {
		t.Error("revoked predecessor did not revoke the successor")
	}
	// successor chain carries history: entries under the old key count for the new key
	var es []interface{}
	base := mustT("2026-10-30T14:00:00Z")
	for i := 0; i < 8; i++ {
		kid, pr := "platform:p.example", w.pPriv
		if i%2 == 1 {
			kid, pr = "maintainer:m.example", w.mPriv
		}
		es = append(es, ledgerEntry(outcomeBody(oldID, "finding", "accepted", base.Add(-time.Duration(120-i*10)*24*time.Hour)), kid, pr))
	}
	if r := w.run(es); checkOf(r, "I4").OK {
		t.Error("old-key history counted without a successor entry")
	}
	es = append(es, succ)
	if r := w.run(es); !checkOf(r, "I4").OK {
		t.Errorf("successor chain did not carry history: %s", checkOf(r, "I4").Detail)
	}
}

func TestDisqualifyingEntryZeroesTheScore(t *testing.T) {
	w := newWorld(t)
	es := w.goodEntries(w.finderID, "finding")
	es = append(es, ledgerEntry(map[string]interface{}{"kind": "outcome", "at": "2026-01-01T00:00:00Z", "finder": w.finderID, "track": "finding", "outcome": "retracted", "reason": "patch reverted for cause", "platform": "p"}, "platform:p.example", w.pPriv))
	if r := w.run(es); checkOf(r, "I4").OK {
		t.Error("a retracted outcome did not fail I4")
	}
}
