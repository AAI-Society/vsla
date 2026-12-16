package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// ------------------------------------------------------------------ receipt (I3) and t_eval

type receiptState struct {
	env      *Envelope
	body     map[string]interface{}
	ok       bool
	sigOK    bool
	anchorOK bool
	integ    time.Time
	err      error
}

func (v *V) platformKeyids() []string {
	var ids []string
	ik := gs(v.pred, "channel.intakeKey")
	if v.in.PlatformKey != "" {
		if ke := v.in.Keyring[v.in.PlatformKey]; ke != nil && ke.Str == ik {
			if r, _ := role(v.in.PlatformKey); r == "platform" {
				return []string{v.in.PlatformKey}
			}
		}
		return nil
	}
	for id, ke := range v.in.Keyring {
		if r, _ := role(id); r == "platform" && ke.Str == ik {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func (v *V) logKey(name string) *KeyEntry { return v.in.Keyring["log:"+name] }

func stripAnchor(body map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{}
	for k, x := range body {
		if k != "anchor" {
			out[k] = x
		}
	}
	return out
}

func (v *V) verifyAnchor(rs *receiptState) (string, error) {
	a := gm(rs.body, "anchor")
	form := gs(a, "form")
	integ, err := gt(a, "integratedTime")
	if err != nil {
		return form, err
	}
	lk := v.logKey(gs(a, "log"))
	if lk == nil {
		return form, fmt.Errorf("log key log:%s is not pinned", gs(a, "log"))
	}
	if !lk.ValidAt(integ) {
		return form, errors.New("log key is outside its validity window at integratedTime")
	}
	bodyBytes, err := Canonical(stripAnchor(rs.body))
	if err != nil {
		return form, err
	}
	switch form {
	case "log-inclusion":
		cp := map[string]interface{}{"log": gv(a, "log"), "treeSize": gv(a, "treeSize"), "rootHash": gv(a, "rootHash"), "integratedTime": gv(a, "integratedTime")}
		cpb, err := Canonical(cp)
		if err != nil {
			return form, err
		}
		sig, err := base64.StdEncoding.DecodeString(gs(a, "checkpointSignature"))
		if err != nil || !VerifyRaw(lk.Key, PAE(typeCheckpoint, cpb), sig) {
			return form, errors.New("checkpoint signature does not verify under the pinned log key")
		}
		root, err := hex.DecodeString(gs(a, "rootHash"))
		if err != nil {
			return form, errors.New("bad rootHash")
		}
		ts, ok1 := gn(a, "treeSize")
		li, ok2 := gn(a, "leafIndex")
		if !ok1 || !ok2 {
			return form, errors.New("treeSize or leafIndex missing")
		}
		var steps []ProofStep
		for _, s := range ga(a, "inclusionProof") {
			side := gs(s, "0")
			h, err := hex.DecodeString(gs(s, "1"))
			if err != nil || (side != "L" && side != "R") {
				return form, errors.New("malformed inclusion proof")
			}
			steps = append(steps, ProofStep{side, h})
		}
		if err := VerifyInclusion(leafHash(bodyBytes), int(li), int(ts), steps, root); err != nil {
			return form, fmt.Errorf("inclusion proof: %v", err)
		}
	case "signed-timestamp":
		if gs(a, "receipt.sha256") != hexSHA(bodyBytes) {
			return form, errors.New("timestamp does not commit to this receipt body")
		}
		tb, err := Canonical(map[string]interface{}{"log": gv(a, "log"), "entryId": gv(a, "entryId"), "integratedTime": gv(a, "integratedTime"), "receipt": gv(a, "receipt")})
		if err != nil {
			return form, err
		}
		sig, err := base64.StdEncoding.DecodeString(gs(a, "signature"))
		if err != nil || !VerifyRaw(lk.Key, PAE(typeTimestamp, tb), sig) {
			return form, errors.New("timestamp signature does not verify under the pinned log key")
		}
	default:
		return form, fmt.Errorf("unknown anchor form %q", form)
	}
	rs.integ = integ
	return form, nil
}

func (v *V) verifyReceiptAndEval() {
	v.tEval, v.tEvalSrc = v.in.Now, "verifier clock"
	rs := &receiptState{}
	v.rcpt = rs
	fail := func(err error) {
		rs.err = err
		v.set("I3", 2, "external", err, "")
	}
	if !v.in.Receipt.Present {
		fail(errors.New("receipt not supplied"))
		return
	}
	if v.in.Receipt.Err != nil {
		fail(fmt.Errorf("receipt unreadable: %v", v.in.Receipt.Err))
		return
	}
	env, err := ParseEnvelope(v.in.Receipt.V)
	if err != nil {
		fail(fmt.Errorf("receipt envelope: %v", err))
		return
	}
	rs.env = env
	if env.PayloadType != typeReceipt {
		fail(fmt.Errorf("receipt payloadType is %q", env.PayloadType))
		return
	}
	bv, err := IsCanonical(env.Payload)
	if err != nil {
		fail(fmt.Errorf("receipt payload: %v", err))
		return
	}
	body, _ := bv.(map[string]interface{})
	if body == nil {
		fail(errors.New("receipt payload is not an object"))
		return
	}
	rs.body = body
	if v.schErr != nil {
		fail(v.schErr)
		return
	}
	if err := v.schemas.Validate("#/$defs/receiptBody", bv); err != nil {
		fail(fmt.Errorf("receipt body does not validate: %v", err))
		return
	}
	// signature under the pinned platform key that channel.intakeKey names
	signedBy := ""
	ids := v.platformKeyids()
	for _, s := range env.Signatures {
		for _, id := range ids {
			if s.KeyID == id && VerifyRaw(v.in.Keyring[id].Key, PAE(env.PayloadType, env.Payload), s.Sig) {
				signedBy = id
			}
		}
	}
	rs.sigOK = signedBy != ""
	// anchor and t_eval
	anchorErr := error(nil)
	form := ""
	if has(body, "anchor") {
		form, anchorErr = v.verifyAnchor(rs)
		rs.anchorOK = anchorErr == nil
	}
	recv, rerr := gt(body, "receivedAt")
	switch {
	case rs.anchorOK:
		v.tEval, v.tEvalSrc = rs.integ, "anchor integratedTime"
	case rs.sigOK && rerr == nil:
		v.tEval, v.tEvalSrc = recv, "receipt receivedAt"
	}
	err = func() error {
		if len(ids) == 0 {
			return errors.New("channel.intakeKey is not a pinned platform: key")
		}
		if !rs.sigOK {
			return errors.New("receipt is not signed under the pinned platform: key that channel.intakeKey names")
		}
		if ke := v.in.Keyring[signedBy]; !ke.ValidAt(v.tEval) {
			return fmt.Errorf("platform key is outside its validity window at t_eval %s", fmtT(v.tEval))
		}
		if gs(body, "statementDigest") != v.payDig {
			return errors.New("statementDigest differs from this envelope's payload digest")
		}
		if gs(body, "channel") != gs(v.pred, "channel.intake") {
			return errors.New("receipt channel differs from channel.intake")
		}
		if rerr != nil {
			return rerr
		}
		fin, err := gt(v.pred, "timestamps.finishedAt")
		if err != nil {
			return err
		}
		if fin.After(recv) {
			return errors.New("statement finishedAt is after the receipt's receivedAt")
		}
		if recv.After(v.in.Now.Add(v.in.Skew)) {
			return errors.New("receivedAt is ahead of the verifier clock")
		}
		if !has(gm(body, "reexecution"), "status") {
			return errors.New("reexecution.status is missing")
		}
		if has(body, "anchor") {
			if anchorErr != nil {
				return fmt.Errorf("anchor: %v", anchorErr)
			}
			if rs.integ.Before(recv) {
				return errors.New("anchor integratedTime is before receivedAt")
			}
			if rs.integ.After(v.in.Now.Add(v.in.Skew)) {
				return errors.New("anchor integratedTime is ahead of the verifier clock")
			}
		}
		if v.in.RequireAnchor {
			if !has(body, "anchor") {
				return errors.New("an anchor is required and the receipt carries none")
			}
			if form != "log-inclusion" && !(form == "signed-timestamp" && v.in.AcceptTimestamp) {
				return fmt.Errorf("a %s anchor does not satisfy the policy", form)
			}
		}
		return nil
	}()
	rs.ok = err == nil
	detail := "receipt signed under the pinned platform key, bound to this statement; t_eval from " + v.tEvalSrc
	if form != "" {
		detail += "; " + form + " anchor verified"
	}
	v.set("I3", 2, "external", err, detail)
	if err != nil {
		rs.err = err
	}
}

// ------------------------------------------------------------------ ledger

type lentry struct {
	idx    int
	canon  []byte
	digest string
	env    *Envelope
	body   map[string]interface{}
	kind   string
	at     time.Time
	signer string
	sigOK  bool
}

type ledgerState struct {
	entries  []*lentry
	parseErr error
	chain    map[string]bool
	root     string
}

func (v *V) prepareLedger() {
	ls := &ledgerState{chain: map[string]bool{}}
	v.ledger = ls
	if !v.in.Ledger.Present {
		ls.parseErr = errors.New("ledger not supplied: a self-reported summary is not evidence")
		return
	}
	if v.in.Ledger.Err != nil {
		ls.parseErr = fmt.Errorf("ledger unreadable: %v", v.in.Ledger.Err)
		return
	}
	arr, ok := v.in.Ledger.V.([]interface{})
	if !ok {
		ls.parseErr = errors.New("ledger is not an array of DSSE envelopes")
		return
	}
	var leaves [][]byte
	for i, raw := range arr {
		fail := func(err error) {
			if ls.parseErr == nil {
				ls.parseErr = fmt.Errorf("entry %d: %v", i, err)
			}
		}
		cb, err := Canonical(raw)
		if err != nil {
			fail(err)
			continue
		}
		leaves = append(leaves, cb)
		env, err := ParseEnvelope(raw)
		if err != nil {
			fail(err)
			continue
		}
		if env.PayloadType != typeLedger {
			fail(fmt.Errorf("payloadType is %q", env.PayloadType))
			continue
		}
		bv, err := IsCanonical(env.Payload)
		if err != nil {
			fail(err)
			continue
		}
		if v.schErr == nil {
			if err := v.schemas.Validate("#/$defs/ledgerEntryBody", bv); err != nil {
				fail(fmt.Errorf("body does not validate: %v", err))
				continue
			}
		}
		body, _ := bv.(map[string]interface{})
		at, err := gt(body, "at")
		if err != nil {
			fail(err)
			continue
		}
		e := &lentry{idx: i, canon: cb, digest: hexSHA(cb), env: env, body: body, kind: gs(body, "kind"), at: at}
		if len(env.Signatures) > 0 {
			e.signer = env.Signatures[0].KeyID
		}
		ls.entries = append(ls.entries, e)
	}
	ls.root = hex.EncodeToString(MerkleRoot(leaves))
}

func (v *V) verifyLedgerEntries() {
	ls := v.ledger
	for _, e := range ls.entries {
		msg := PAE(e.env.PayloadType, e.env.Payload)
		switch e.kind {
		case "outcome":
			r, _ := role(e.signer)
			ke := v.in.Keyring[e.signer]
			e.sigOK = (r == "platform" || r == "maintainer") && ke != nil && ke.ValidAt(v.tEval) &&
				len(e.env.Signatures) > 0 && VerifyRaw(ke.Key, msg, e.env.Signatures[0].Sig)
		case "successor":
			oldK, err1 := parseEdKey(gs(e.body, "finder"))
			newK, err2 := parseEdKey(gs(e.body, "successor"))
			if err1 == nil && err2 == nil {
				a, b := false, false
				for _, s := range e.env.Signatures {
					a = a || VerifyRaw(oldK, msg, s.Sig)
					b = b || VerifyRaw(newK, msg, s.Sig)
				}
				e.sigOK = a && b
			}
		case "revoke":
			by := gs(e.body, "revokedBy")
			r, _ := role(by)
			ke := v.in.Keyring[by]
			if r == "operator" && ke != nil && ke.ValidAt(v.tEval) {
				for _, s := range e.env.Signatures {
					if s.KeyID == by && VerifyRaw(ke.Key, msg, s.Sig) {
						e.sigOK = true
					}
				}
			}
		}
	}
	if v.finderPk != "" {
		ls.chain[v.finderPk] = true
	}
	for i := 0; i < 64; i++ {
		changed := false
		for _, e := range ls.entries {
			if e.kind == "successor" && e.sigOK && ls.chain[gs(e.body, "successor")] && !ls.chain[gs(e.body, "finder")] {
				ls.chain[gs(e.body, "finder")] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
}

// ------------------------------------------------------------------ I1

func (v *V) i1() {
	var detail string
	err := func() error {
		if v.finderPk == "" {
			return errors.New("finder.publicKey is missing")
		}
		var ids []string
		for id, ke := range v.in.Keyring {
			if r, _ := role(id); r == "finder" && ke.Str == v.finderPk {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		if len(ids) == 0 {
			return errors.New("finder key is not pinned")
		}
		valid := false
		for _, id := range ids {
			if v.in.Keyring[id].ValidAt(v.tEval) {
				valid = true
			}
		}
		if !valid {
			return fmt.Errorf("finder key is outside its validity window at t_eval %s", fmtT(v.tEval))
		}
		for _, e := range v.ledger.entries {
			if e.kind == "revoke" && e.sigOK && v.ledger.chain[gs(e.body, "finder")] && !e.at.After(v.tEval) {
				return fmt.Errorf("finder key (chain) revoked by %s at %s, not after t_eval %s", gs(e.body, "revokedBy"), fmtT(e.at), fmtT(v.tEval))
			}
		}
		if strings.TrimSpace(gs(v.pred, "finder.operator")) == "" {
			return errors.New("finder.operator is missing")
		}
		if !isHex64(gs(v.pred, "finder.harness.digest.sha256")) {
			return errors.New("finder.harness.digest is missing")
		}
		if gs(v.pred, "authorization.basis") == "" {
			return errors.New("authorization.basis is missing")
		}
		detail = fmt.Sprintf("finder key pinned and valid at t_eval %s; no revocation seen", fmtT(v.tEval))
		return nil
	}()
	v.set("I1", 1, "external", err, detail)
}

// ------------------------------------------------------------------ I2

func (v *V) i2() {
	err := func() error {
		in := gs(v.pred, "channel.intake")
		if in == "" || gs(v.pred, "channel.intakeKey") == "" {
			return errors.New("channel.intake or channel.intakeKey is missing")
		}
		if v.in.Intake == "" {
			return errors.New("no expected intake supplied: nothing to compare channel.intake to")
		}
		if in != v.in.Intake {
			return fmt.Errorf("channel.intake %q is not the channel this verifier represents (%q)", in, v.in.Intake)
		}
		if len(v.platformKeyids()) == 0 {
			return errors.New("channel.intakeKey does not equal a pinned platform: key")
		}
		return nil
	}()
	v.set("I2", 2, "external", err, "channel.intake is this platform and channel.intakeKey is a pinned platform: key")
}

// ------------------------------------------------------------------ I4

func (v *V) i4() {
	var detail string
	err := func() error {
		ls := v.ledger
		if ls.parseErr != nil {
			return ls.parseErr
		}
		if !has(v.pred, "history") {
			return errors.New("statement carries no history section")
		}
		if want := gs(v.pred, "history.root"); want != ls.root {
			return fmt.Errorf("root over the presented ledger %s... differs from history.root %s...", ls.root[:12], short(want))
		}
		if v.in.HasLast {
			if v.in.LastCount > len(ls.entries) {
				return errors.New("ledger-fork: the ledger is shorter than the one this receiver was shown")
			}
			var cs [][]byte
			for _, e := range ls.entries[:v.in.LastCount] {
				cs = append(cs, e.canon)
			}
			if hex.EncodeToString(MerkleRoot(cs)) != v.in.LastRoot {
				return errors.New("ledger-fork: the ledger does not extend the one this receiver was shown (prefix root differs)")
			}
		}
		if v.in.Required.Present {
			if v.in.Required.Err != nil {
				return fmt.Errorf("required entries unreadable: %v", v.in.Required.Err)
			}
			arr, _ := v.in.Required.V.([]interface{})
			have := map[string]bool{}
			for _, e := range ls.entries {
				have[string(e.canon)] = true
			}
			for i, r := range arr {
				cb, err := Canonical(r)
				if err != nil || !have[string(cb)] {
					return fmt.Errorf("ledger-fork: an entry this verifier countersigned (required entry %d) is not in the presented ledger", i)
				}
			}
		}
		// outcome log
		commit := map[string]time.Time{}
		haveLog := false
		if v.in.OutcomeLog.Present {
			c, err := v.checkOutcomeLog()
			if err != nil {
				return err
			}
			commit, haveLog = c, true
		}
		if v.in.RequireCommitments && !haveLog {
			return errors.New("commitments are required and no verifiable outcome log is pinned")
		}
		// filter
		track := v.track
		var scored []ScoredEntry
		for _, e := range ls.entries {
			if e.kind != "outcome" || !e.sigOK || !ls.chain[gs(e.body, "finder")] || gs(e.body, "track") != track {
				continue
			}
			fam := gs(e.body, "family")
			if fam == "" {
				fam = "software"
			}
			if fam != v.family {
				continue
			}
			at := e.at
			if t, ok := commit[e.digest]; ok {
				at = t
			} else if v.in.RequireCommitments {
				continue
			}
			se := ScoredEntry{Outcome: gs(e.body, "outcome"), Vouched: gb(e.body, "vouched"), At: at}
			_, se.Operator = role(e.signer)
			if c, ok := gn(e.body, "claimed"); ok {
				ci := int(c)
				se.Claimed = &ci
			}
			if c, ok := gn(e.body, "verified"); ok {
				ci := int(c)
				se.Verified = &ci
			}
			scored = append(scored, se)
		}
		r := TrustScore(scored, v.tEval)
		f := v.in.Floors
		detail = fmt.Sprintf("score %.4f (n=%d a=%d m=%d o=%d x=%d age=%.0fd) meets floors", r.Score, r.N, r.A, r.M, r.O, r.X, r.AgeDays)
		var miss []string
		if r.Disqualified != "" {
			miss = append(miss, "disqualified: "+r.Disqualified)
		}
		// the floors are judged on the score rounded to four decimals and the age rounded to one (verification.md, Conventions)
		if math.Round(r.Score*1e4)/1e4 < f.Score {
			miss = append(miss, fmt.Sprintf("score %.4f < %.2f", r.Score, f.Score))
		}
		if r.N < f.MinEntries {
			miss = append(miss, fmt.Sprintf("%d counted entries < %d", r.N, f.MinEntries))
		}
		if r.M < f.MinSigners {
			miss = append(miss, fmt.Sprintf("%d countersigners < %d", r.M, f.MinSigners))
		}
		if math.Round(r.AgeDays*10)/10 < f.MinAgeDays {
			miss = append(miss, fmt.Sprintf("ledger age %.0f days < %.0f", r.AgeDays, f.MinAgeDays))
		}
		if len(miss) > 0 {
			return errors.New("floors not met: " + strings.Join(miss, "; "))
		}
		return nil
	}()
	v.set("I4", 2, "external", err, detail)
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// checkOutcomeLog verifies the pinned outcome log view and returns digest(entry) -> integration time for
// the commitments, failing with ledger-fork when a commitment under the finder's key chain and the statement's
// track has no opening in the presented ledger (VSLA-V-8).
func (v *V) checkOutcomeLog() (map[string]time.Time, error) {
	ol := v.in.OutcomeLog
	if ol.Err != nil {
		return nil, fmt.Errorf("outcome log unreadable: %v", ol.Err)
	}
	if v.schErr == nil {
		if err := v.schemas.Validate("#/$defs/outcomeLogView", ol.V); err != nil {
			return nil, fmt.Errorf("outcome log does not validate: %v", err)
		}
	}
	lk := v.logKey(gs(ol.V, "log"))
	if lk == nil {
		return nil, fmt.Errorf("outcome log key log:%s is not pinned", gs(ol.V, "log"))
	}
	if !lk.ValidAt(v.tEval) {
		return nil, errors.New("outcome log key is outside its validity window at t_eval")
	}
	cp, err := Canonical(map[string]interface{}{"log": gv(ol.V, "log"), "treeSize": gv(ol.V, "treeSize"), "rootHash": gv(ol.V, "rootHash"), "integratedTime": gv(ol.V, "integratedTime")})
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(gs(ol.V, "checkpointSignature"))
	if err != nil || !VerifyRaw(lk.Key, PAE(typeCheckpoint, cp), sig) {
		return nil, errors.New("outcome log checkpoint signature does not verify under the pinned log key")
	}
	leaves := ga(ol.V, "leaves")
	var lb [][]byte
	for _, l := range leaves {
		cb, err := Canonical(l)
		if err != nil {
			return nil, err
		}
		lb = append(lb, cb)
	}
	if n, _ := gn(ol.V, "treeSize"); int(n) != len(leaves) || hex.EncodeToString(MerkleRoot(lb)) != gs(ol.V, "rootHash") {
		return nil, errors.New("outcome log leaves do not match its checkpoint")
	}
	chainDigests := map[string]bool{}
	for k := range v.ledger.chain {
		chainDigests[hexSHA([]byte(k))] = true
	}
	present := map[string]bool{}
	for _, e := range v.ledger.entries {
		present[e.digest] = true
	}
	out := map[string]time.Time{}
	for _, l := range leaves {
		if !chainDigests[gs(l, "finder")] || gs(l, "track") != v.track {
			continue
		}
		d := gs(l, "entry")
		if !present[d] {
			return nil, fmt.Errorf("ledger-fork: outcome log holds a commitment (%s...) with no opening in the presented ledger", short(d))
		}
		t, err := gt(l, "integratedTime")
		if err != nil {
			return nil, err
		}
		out[d] = t
	}
	return out, nil
}
