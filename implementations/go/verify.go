package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

type Check struct {
	ID     string `json:"id"`
	Level  int    `json:"level"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
	Kind   string `json:"kind"`
}

type Pillar struct {
	Level  int     `json:"level"`
	Failed *string `json:"failed"`
	Checks []Check `json:"checks"`
}

type Levels struct {
	Evidence    int `json:"evidence"`
	Identity    int `json:"identity"`
	Environment int `json:"environment"`
}

type Pillars struct {
	Evidence    Pillar `json:"evidence"`
	Identity    Pillar `json:"identity"`
	Environment Pillar `json:"environment"`
}

type Result struct {
	Claimed  int     `json:"claimed"`
	Verified int     `json:"verified"`
	Track    string  `json:"track"`
	Levels   Levels  `json:"levels"`
	Pillars  Pillars `json:"pillars"`
	Summary  string  `json:"summary"`
	TEval    string  `json:"tEval"`
}

// FailedIDs lists every check that failed, in pillar order.
func (r *Result) FailedIDs() []string {
	var out []string
	for _, p := range []Pillar{r.Pillars.Evidence, r.Pillars.Identity, r.Pillars.Environment} {
		for _, c := range p.Checks {
			if !c.OK {
				out = append(out, c.ID)
			}
		}
	}
	return out
}

const (
	typeStatement  = "application/vnd.in-toto+json"
	typeReceipt    = "application/vnd.vsla.receipt+json"
	typeLedger     = "application/vnd.vsla.ledger-entry+json"
	typeWeights    = "application/vnd.vsla.weights-attestation+json"
	typeCheckpoint = "application/vnd.vsla.log-checkpoint+json"
	typeTimestamp  = "application/vnd.vsla.receipt-timestamp+json"
)

var reCommit = regexp.MustCompile("^[0-9a-f]{7,40}$")

type V struct {
	in      *Inputs
	schemas *Schemas
	schErr  error

	env      *Envelope
	stmt     map[string]interface{}
	pred     map[string]interface{}
	payDig   string
	track    string
	family   string
	commit   string
	finderPk string

	tEval    time.Time
	tEvalSrc string

	rcpt   *receiptState
	ledger *ledgerState

	n3OK       bool
	enclaveKey ed25519.PublicKey
	envBasis   string

	checks   map[string]Check
	panicMsg string
}

func (v *V) set(id string, level int, kind string, err error, okDetail string) Check {
	c := Check{ID: id, Level: level, Kind: kind, OK: err == nil, Detail: okDetail}
	if err != nil {
		c.Detail = err.Error()
	}
	v.checks[id] = c
	return c
}

func Verify(in *Inputs) *Result {
	in.defaults()
	v := &V{in: in, checks: map[string]Check{}}
	raw := embeddedSchema
	if in.Schema != nil {
		raw = in.Schema
	}
	v.schemas, v.schErr = NewSchemas(raw)
	func() {
		// A malformed input is a failed check, never an exception (VSLA-V-3): whatever panics below is
		// turned into failures of the checks that did not get to run.
		defer func() {
			if r := recover(); r != nil {
				v.panicMsg = fmt.Sprint(r)
			}
		}()
		v.loadStatement()
		v.e1()
		v.e2()
		v.prepareLedger()
		v.verifyReceiptAndEval() // determines t_eval, I3
		v.verifyLedgerEntries()
		v.e3()
		v.e4()
		v.e5()
		v.e6()
		v.e7()
		v.e8()
		v.i1()
		v.i2()
		v.i4()
		v.n1()
		v.n2()
		v.n3()
		v.i5()
	}()
	if v.tEval.IsZero() {
		v.tEval = in.Now
	}
	return v.assemble()
}

var checkTable = []struct {
	id    string
	level int
	kind  string
}{
	{"E1", 1, "structural"}, {"E2", 1, "external"}, {"E3", 1, "external"}, {"E4", 1, "structural"}, {"E5", 1, "structural"},
	{"E6", 1, "structural"}, {"E7", 2, "external"}, {"E8", 2, "external"},
	{"I1", 1, "external"}, {"I2", 2, "external"}, {"I3", 2, "external"}, {"I4", 2, "external"}, {"I5", 3, "external"},
	{"N1", 1, "structural"}, {"N2", 2, "external"}, {"N3", 3, "external"},
}

func (v *V) assemble() *Result {
	for _, c := range checkTable {
		if _, ok := v.checks[c.id]; !ok {
			v.checks[c.id] = Check{ID: c.id, Level: c.level, Kind: c.kind, OK: false, Detail: "not evaluated: internal error on malformed input: " + v.panicMsg}
		}
	}
	order := func(ids ...string) []Check {
		var cs []Check
		for _, id := range ids {
			cs = append(cs, v.checks[id])
		}
		return cs
	}
	mk := func(cs []Check) Pillar {
		level := 0
		for l := 1; l <= 3; l++ {
			ok := true
			for _, c := range cs {
				if c.Level == l && !c.OK {
					ok = false
				}
			}
			if !ok {
				break
			}
			level = l
		}
		p := Pillar{Level: level, Checks: cs}
		for _, c := range cs {
			if !c.OK {
				id := c.ID
				p.Failed = &id
				break
			}
		}
		return p
	}
	r := &Result{Track: v.track}
	r.Pillars.Evidence = mk(order("E1", "E2", "E3", "E4", "E5", "E6", "E7", "E8"))
	r.Pillars.Identity = mk(order("I1", "I2", "I3", "I4", "I5"))
	r.Pillars.Environment = mk(order("N1", "N2", "N3"))
	// Evidence has no check of its own at L3: it reaches L3 only together with the Environment pillar.
	if r.Pillars.Evidence.Level == 3 && r.Pillars.Environment.Level < 3 {
		r.Pillars.Evidence.Level = 2
	}
	if cl, ok := gn(v.pred, "claimedLevel"); ok && cl >= 0 && cl <= 3 {
		r.Claimed = int(cl)
	}
	r.Levels = Levels{r.Pillars.Evidence.Level, r.Pillars.Identity.Level, r.Pillars.Environment.Level}
	ver := r.Claimed
	for _, l := range []int{r.Levels.Evidence, r.Levels.Identity, r.Levels.Environment} {
		if l < ver {
			ver = l
		}
	}
	r.Verified = ver
	basis := "none"
	if v.hasAPIModel() {
		basis = "api-served"
	} else if v.n3OK {
		basis = gs(v.pred, "environment.type")
	}
	tr := "Finding"
	if v.track == "patch" {
		tr = "Patch"
	}
	r.Summary = fmt.Sprintf("%s L%d (Evidence L%d · Identity L%d · Environment L%d, %s)", tr, ver,
		r.Levels.Evidence, r.Levels.Identity, r.Levels.Environment, basis)
	if d := gm(v.pred, "description"); d != nil {
		st := "unchecked"
		if gs(d, "format") == "report" && v.in.Report.Present && v.in.Report.Err == nil {
			st = "checked"
		}
		r.Summary = strings.TrimSuffix(r.Summary, ")") + "; description " + gs(d, "format") + ", " + st + ")"
	}
	r.TEval = fmtT(v.tEval)
	return r
}

func (v *V) hasAPIModel() bool {
	for _, m := range ga(v.pred, "mbom.models") {
		if gs(m, "serving") == "api" {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ statement / E1 / E2

func (v *V) loadStatement() {
	v.family = "software"
	if v.in.EnvelopeErr != nil {
		return
	}
	ev, err := ParseStrict(v.in.Envelope)
	if err != nil {
		v.in.EnvelopeErr = err
		return
	}
	env, err := ParseEnvelope(ev)
	if err != nil {
		v.in.EnvelopeErr = err
		return
	}
	v.env = env
	v.payDig = hexSHA(env.Payload)
	pv, err := ParseStrict(env.Payload)
	if err != nil {
		return
	}
	if m, ok := pv.(map[string]interface{}); ok {
		v.stmt = m
		v.pred = gm(m, "predicate")
		v.track = gs(v.pred, "track")
		v.commit = gs(m, "subject.1.digest.gitCommit")
		v.finderPk = gs(v.pred, "finder.publicKey")
		if f := gs(v.pred, "description.family"); f != "" {
			v.family = f
		}
	}
}

func (v *V) e1() {
	err := func() error {
		if v.in.EnvelopeErr != nil {
			return fmt.Errorf("envelope: %v", v.in.EnvelopeErr)
		}
		if v.env.PayloadType != typeStatement {
			return fmt.Errorf("payloadType is %q, not %s", v.env.PayloadType, typeStatement)
		}
		if _, err := IsCanonical(v.env.Payload); err != nil {
			return fmt.Errorf("payload: %v", err)
		}
		if v.stmt == nil {
			return errors.New("payload is not a JSON object")
		}
		if gs(v.stmt, "_type") != "https://in-toto.io/Statement/v1" {
			return errors.New("_type is not https://in-toto.io/Statement/v1")
		}
		if gs(v.stmt, "predicateType") != "https://vsla.dev/provenance/v1" {
			return errors.New("predicateType is not https://vsla.dev/provenance/v1")
		}
		subj := ga(v.stmt, "subject")
		if len(subj) == 0 {
			return errors.New("subject is missing or empty")
		}
		for i, s := range subj {
			if gs(s, "name") == "" || gm(s, "digest") == nil {
				return fmt.Errorf("subject[%d] needs a name and a digest", i)
			}
		}
		if v.pred == nil {
			return errors.New("predicate is missing")
		}
		if v.schErr != nil {
			return fmt.Errorf("schema unavailable: %v", v.schErr)
		}
		if err := v.schemas.Validate("", v.pred); err != nil {
			return fmt.Errorf("predicate does not validate: %v", err)
		}
		return nil
	}()
	v.set("E1", 1, "structural", err, "envelope parses, payload is byte-canonical, statement and predicate type correct, predicate validates against the schema")
}

func (v *V) e2() {
	err := func() error {
		if v.env == nil {
			return errors.New("no envelope")
		}
		if v.in.Keyring == nil || len(v.in.Keyring) == 0 {
			return errors.New("no pinned keys")
		}
		var why []string
		for _, s := range v.env.Signatures {
			r, _ := role(s.KeyID)
			if r != "finder" {
				continue
			}
			ke := v.in.Keyring[s.KeyID]
			if ke == nil {
				why = append(why, s.KeyID+" is not pinned")
				continue
			}
			if !VerifyRaw(ke.Key, PAE(v.env.PayloadType, v.env.Payload), s.Sig) {
				why = append(why, s.KeyID+": signature does not verify")
				continue
			}
			if ke.Str != v.finderPk {
				why = append(why, s.KeyID+": pinned key differs from finder.publicKey")
				continue
			}
			return nil
		}
		if len(why) == 0 {
			return errors.New("no finder: signature on the envelope")
		}
		return errors.New(strings.Join(why, "; "))
	}()
	v.set("E2", 1, "external", err, "finder signature verifies under the pinned key, which is finder.publicKey")
}

// ------------------------------------------------------------------ E3

var reportFields = []string{"title", "description", "repo", "package", "affected_versions", "proof_of_concept", "cwe", "cvss_vector", "suggested_fix"}

// ReportDigest is sha256 over the canonical JSON of the fields that describe the bug (never contact or credit).
func ReportDigest(report interface{}) (string, error) {
	m, ok := report.(map[string]interface{})
	if !ok {
		return "", errors.New("report is not a JSON object")
	}
	sub := map[string]interface{}{}
	for _, k := range reportFields {
		if x, ok := m[k]; ok {
			sub[k] = x
		}
	}
	c, err := Canonical(sub)
	if err != nil {
		return "", err
	}
	return hexSHA(c), nil
}

func (v *V) e3() {
	var notes []string
	err := func() error {
		if v.pred == nil {
			return errors.New("no predicate")
		}
		s0 := gs(v.stmt, "subject.0.digest.sha256")
		if !isHex64(s0) {
			return errors.New("subject[0] carries no sha256 digest")
		}
		if !reCommit.MatchString(v.commit) {
			return errors.New("subject[1] does not name a git commit")
		}
		if rev := gs(v.pred, "reproduction.revision"); rev != v.commit {
			return fmt.Errorf("reproduction.revision %q differs from subject[1] commit %q", rev, v.commit)
		}
		format := "report"
		desc := gm(v.pred, "description")
		if desc != nil {
			format = gs(desc, "format")
		}
		if format == "report" {
			if v.in.Report.Present {
				if v.in.Report.Err != nil {
					return fmt.Errorf("report unreadable: %v", v.in.Report.Err)
				}
				d, err := ReportDigest(v.in.Report.V)
				if err != nil {
					return err
				}
				if d != s0 {
					return fmt.Errorf("subject[0] %s differs from the report digest %s", s0[:12], d[:12])
				}
				if desc != nil && gs(desc, "record.sha256") != d {
					return errors.New("description.record differs from the report digest")
				}
				notes = append(notes, "report digest matches")
			} else {
				notes = append(notes, "report not supplied: subject[0] unchecked")
			}
		} else {
			notes = append(notes, "description format "+format+" not implemented: unchecked")
		}
		if v.track == "patch" {
			if gs(v.stmt, "subject.2.digest.sha256") != gs(v.pred, "patch.diffDigest.sha256") || gs(v.stmt, "subject.2.digest.sha256") == "" {
				return errors.New("subject[2] differs from patch.diffDigest")
			}
		}
		// ordering of times
		ts0, e0 := gt(v.pred, "timestamps.startedAt")
		ts1, e1 := gt(v.pred, "timestamps.finishedAt")
		r0, e2 := gt(v.pred, "reproduction.startedAt")
		r1, e3 := gt(v.pred, "reproduction.finishedAt")
		for _, e := range []error{e0, e1, e2, e3} {
			if e != nil {
				return e
			}
		}
		if ts0.After(r0) || r0.After(r1) || r1.After(ts1) {
			return errors.New("timestamps are not ordered: timestamps.startedAt <= reproduction.startedAt <= reproduction.finishedAt <= timestamps.finishedAt")
		}
		if ts1.After(v.in.Now.Add(v.in.Skew)) {
			return fmt.Errorf("finishedAt %s is ahead of the verifier clock %s", fmtT(ts1), fmtT(v.in.Now))
		}
		return nil
	}()
	v.set("E3", 1, "external", err, strings.Join(append(notes, "subject, revision and times bind"), "; "))
}

// ------------------------------------------------------------------ E4 E5 E6

func (v *V) e4() {
	err := func() error {
		models := ga(v.pred, "mbom.models")
		if len(models) == 0 {
			return errors.New("mbom.models is empty or missing")
		}
		for i, m := range models {
			s := gs(m, "serving")
			if s != "api" && s != "self-hosted" && s != "tee" {
				return fmt.Errorf("model %d has no valid serving mode", i)
			}
			if s != "api" {
				if !has(m, "weights.digest") && gv(m, "weights.unmeasured") != true {
					return fmt.Errorf("model %d (%s) is %s without a weight digest or unmeasured: true", i, gs(m, "name"), s)
				}
			}
		}
		return nil
	}()
	v.set("E4", 1, "structural", err, "MBOM lists models with serving modes; self-hosted and TEE models carry a weight digest or unmeasured")
}

func (v *V) leafBytes() ([][]byte, error) {
	var out [][]byte
	for i, l := range v.in.Leaves.V.([]interface{}) {
		if _, ok := l.(map[string]interface{}); !ok {
			return nil, fmt.Errorf("leaf %d is not an object", i)
		}
		c, err := Canonical(l)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (v *V) e5() {
	note := ""
	err := func() error {
		root := gs(v.pred, "transcript.root")
		if !isHex64(root) {
			return errors.New("transcript.root is missing")
		}
		if !v.in.Leaves.Present {
			if v.in.RequireLeaves {
				return errors.New("leaves not supplied and the policy requires them")
			}
			note = "leaves not supplied: only the root's presence is checked"
			return nil
		}
		if v.in.Leaves.Err != nil {
			return fmt.Errorf("leaves unreadable: %v", v.in.Leaves.Err)
		}
		if _, ok := v.in.Leaves.V.([]interface{}); !ok {
			return errors.New("leaves is not an array")
		}
		lb, err := v.leafBytes()
		if err != nil {
			return err
		}
		if got := hex.EncodeToString(MerkleRoot(lb)); got != root {
			return fmt.Errorf("RFC 6962 root %s... differs from transcript.root %s...", got[:12], root[:12])
		}
		if n, ok := gn(v.pred, "transcript.leafCount"); !ok || int(n) != len(lb) {
			return fmt.Errorf("leafCount %v differs from %d leaves", n, len(lb))
		}
		leaves := v.in.Leaves.V.([]interface{})
		for i, l := range leaves {
			if sq, ok := gn(l, "seq"); ok && int(sq) != i {
				return fmt.Errorf("leaf %d carries seq %d", i, int(sq))
			}
		}
		if len(leaves) == 0 || gs(leaves[0], "kind") != "measure" {
			return errors.New("leaf 0 is not a measure leaf")
		}
		cmd := gs(v.pred, "reproduction.command")
		cmdDig := gs(v.pred, "reproduction.commandDigest.sha256")
		// the verify leaf is the first leaf of kind verify whose what is reproduction
		var verifyLeaves []interface{}
		for _, l := range leaves {
			if gs(l, "kind") == "verify" && gs(l, "what") == "reproduction" {
				verifyLeaves = append(verifyLeaves, l)
				break
			}
		}
		for _, l := range verifyLeaves {
			ex, ok := gn(l, "exit")
			oe, ok2 := gn(v.pred, "reproduction.observedExit")
			if !ok || !ok2 || ex != oe {
				continue
			}
			if sf, ok := gv(l, "securityFailure").(bool); !ok || sf != gb(v.pred, "reproduction.securityFailure") {
				continue
			}
			if gs(l, "output.sha256") != gs(v.pred, "reproduction.outputDigest.sha256") {
				continue
			}
			lcmd, hasCmd := gv(l, "command").(string)
			lcd := gs(l, "commandDigest.sha256")
			if hasCmd && lcd == "" {
				lcd = hexSHA([]byte(lcmd))
			}
			if cmd != "" {
				if hasCmd && lcmd == cmd || (lcd != "" && lcd == hexSHA([]byte(cmd))) {
					note = "leaves match the root and the reproduction section"
					return nil
				}
			} else if cmdDig != "" && lcd == cmdDig {
				note = "leaves match the root and the reproduction section"
				return nil
			}
		}
		return errors.New("no verify leaf agrees with the reproduction section (command, exit, classification, output digest)")
	}()
	v.set("E5", 1, "structural", err, note)
}

func (v *V) e6() {
	err := func() error {
		if gs(v.pred, "reproduction.executor") != "code" {
			return errors.New("reproduction.executor is not \"code\"")
		}
		hc, hd := has(v.pred, "reproduction.command"), has(v.pred, "reproduction.commandDigest")
		if hc == hd {
			return errors.New("exactly one of reproduction.command and reproduction.commandDigest must be present")
		}
		switch v.track {
		case "finding":
			oe, ok1 := gn(v.pred, "reproduction.observedExit")
			ee, ok2 := gn(v.pred, "reproduction.expectedExit")
			if !ok1 || !ok2 || oe != 1 || ee != 1 {
				return errors.New("Finding track needs observedExit == expectedExit == 1")
			}
			if !gb(v.pred, "reproduction.securityFailure") {
				return errors.New("securityFailure is not true")
			}
		case "patch":
			for _, k := range []string{"applied", "reproductionPasses", "suitePasses"} {
				if !gb(v.pred, "patch."+k) {
					return fmt.Errorf("patch.%s is not true", k)
				}
			}
		default:
			return errors.New("track is neither finding nor patch")
		}
		return nil
	}()
	v.set("E6", 1, "structural", err, "reproduction was executed by code and is the finder's own consistent account")
}

// ------------------------------------------------------------------ E7 E8

type reexecSource struct {
	name string
	rec  map[string]interface{}
}

func (v *V) reexecSources() []reexecSource {
	var out []reexecSource
	if v.in.Reexec.Present && v.in.Reexec.Err == nil {
		if m, ok := v.in.Reexec.V.(map[string]interface{}); ok {
			out = append(out, reexecSource{"the verifier's own re-execution", m})
		}
	}
	if v.rcpt != nil && v.rcpt.ok {
		if m := gm(v.rcpt.body, "reexecution"); m != nil {
			out = append(out, reexecSource{"the platform receipt", m})
		}
	}
	return out
}

var isolationRank = map[string]int{"process": 0, "container": 1, "vm": 2, "emulated": 2, "hardware-in-the-loop": 2}

func (v *V) e7() {
	srcs := v.reexecSources()
	var why []string
	if len(srcs) == 0 {
		if v.in.Reexec.Present && v.in.Reexec.Err != nil {
			why = append(why, "re-execution input unreadable: "+v.in.Reexec.Err.Error())
		}
		if v.in.Receipt.Present && (v.rcpt == nil || !v.rcpt.ok) {
			why = append(why, "the receipt failed I3 and is ignored")
		}
		if len(why) == 0 {
			why = append(why, "nobody but the finder ran the test (no re-execution and no verified receipt)")
		}
		v.set("E7", 2, "external", errors.New(strings.Join(why, "; ")), "")
		return
	}
	for _, s := range srcs {
		err := func() error {
			rec := s.rec
			if gs(rec, "status") != "matched" {
				return fmt.Errorf("status is %q, not matched", gs(rec, "status"))
			}
			if gs(rec, "revision") != v.commit || v.commit == "" {
				return errors.New("re-executed revision differs from the subject revision")
			}
			if td := gs(rec, "testDigest.sha256"); td == "" || td != gs(v.pred, "reproduction.test.digest.sha256") {
				return errors.New("re-executed test digest differs from the statement's test digest")
			}
			switch v.track {
			case "finding":
				if !gb(rec, "securityFailure") {
					return errors.New("the receiver's classifier did not report a securityFailure")
				}
				if !gb(rec, "touchedSubject") {
					return errors.New("the test did not touch the subject package")
				}
				k := gs(rec, "control.kind")
				if (k != "reference-revision" && k != "candidate-fix") || !gb(rec, "control.testUnchanged") || !gb(rec, "control.passed") {
					return errors.New("no passing control execution of the unchanged test")
				}
			case "patch":
				for _, f := range []string{"applied", "reproductionPasses", "suitePasses"} {
					if !gb(rec, f) {
						return fmt.Errorf("%s is not true", f)
					}
				}
			default:
				return errors.New("unknown track")
			}
			if req := v.in.RequireIsolation; req != "" {
				rr, ok := isolationRank[req]
				got, ok2 := isolationRank[gs(rec, "sandbox.isolation")]
				if !ok || !ok2 || got < rr {
					return fmt.Errorf("sandbox isolation %q is below the required %q", gs(rec, "sandbox.isolation"), req)
				}
			}
			return nil
		}()
		if err == nil {
			v.set("E7", 2, "external", nil, "re-executed at the subject revision with status matched by "+s.name)
			return
		}
		why = append(why, s.name+": "+err.Error())
	}
	v.set("E7", 2, "external", errors.New(strings.Join(why, "; ")), "")
}

func (v *V) e8() {
	if v.track != "patch" {
		v.set("E8", 2, "external", nil, "not applicable on the Finding track")
		return
	}
	srcs := v.reexecSources()
	if len(srcs) == 0 {
		v.set("E8", 2, "external", errors.New("no verified receipt or own re-execution carries the receiver's review"), "")
		return
	}
	var why []string
	for _, s := range srcs {
		if err := v.reviewOK(s.rec); err != nil {
			why = append(why, s.name+": "+err.Error())
			continue
		}
		v.set("E8", 2, "external", nil, "receiver review approved by reviewers of families outside the MBOM ("+s.name+")")
		return
	}
	v.set("E8", 2, "external", errors.New(strings.Join(why, "; ")), "")
}

// DeriveFamily derives a model family from provider and model name against this verifier's own table.
func DeriveFamily(provider, name string) string {
	n, p := strings.ToLower(name), strings.ToLower(provider)
	byName := []struct{ sub, fam string }{
		{"claude", "claude"}, {"gpt", "gpt"}, {"chatgpt", "gpt"}, {"o1-", "gpt"}, {"o3", "gpt"}, {"o4-", "gpt"},
		{"gemini", "gemini"}, {"gemma", "gemma"}, {"llama", "llama"}, {"mixtral", "mistral"}, {"mistral", "mistral"},
		{"codestral", "mistral"}, {"qwen", "qwen"}, {"qwq", "qwen"}, {"deepseek", "deepseek"}, {"grok", "grok"},
		{"command-r", "command"}, {"phi-", "phi"}, {"falcon", "falcon"}, {"nemotron", "nemotron"},
	}
	for _, e := range byName {
		if strings.Contains(n, e.sub) {
			return e.fam
		}
	}
	byProv := map[string]string{"anthropic": "claude", "openai": "gpt", "google": "gemini", "meta": "llama",
		"mistralai": "mistral", "mistral": "mistral", "qwen": "qwen", "alibaba": "qwen", "deepseek": "deepseek",
		"xai": "grok", "cohere": "command", "microsoft": "phi"}
	if f, ok := byProv[p]; ok {
		return f
	}
	return ""
}

func (v *V) mbomAttestedAll() bool {
	for _, m := range ga(v.pred, "mbom.models") {
		if gs(m, "serving") == "api" || v.attestationErr(m) != nil {
			return false
		}
	}
	return true
}

func (v *V) reviewOK(rec map[string]interface{}) error {
	if sc := gs(rec, "scope"); sc != "source-only" {
		return fmt.Errorf("the receiver's computed scope is %q, not source-only", sc)
	}
	if gs(v.pred, "patch.scope") != "source-only" {
		return errors.New("the statement's own patch scope is not source-only (VSLA-F-18)")
	}
	rv := gm(rec, "review")
	if rv == nil {
		return errors.New("no review")
	}
	if !gb(rv, "approved") || !gb(rv, "distinctFamily") {
		return errors.New("review.approved and review.distinctFamily must both be true")
	}
	rs := ga(rv, "reviewers")
	if len(rs) == 0 {
		return errors.New("review.reviewers is missing")
	}
	declared := map[string]bool{}
	for _, m := range ga(v.pred, "mbom.models") {
		if f := strings.ToLower(gs(m, "family")); f != "" {
			declared[f] = true
		}
		if f := DeriveFamily(gs(m, "provider"), gs(m, "name")); f != "" {
			declared[f] = true
		}
	}
	fams := map[string]bool{}
	for i, r := range rs {
		for _, k := range []string{"provider", "model", "version", "family"} {
			if gs(r, k) == "" {
				return fmt.Errorf("reviewer %d does not name its %s", i, k)
			}
		}
		if !gb(r, "approved") {
			return fmt.Errorf("reviewer %d (%s) did not approve", i, gs(r, "model"))
		}
		label := strings.ToLower(gs(r, "family"))
		derived := DeriveFamily(gs(r, "provider"), gs(r, "model"))
		if declared[label] || (derived != "" && declared[derived]) {
			continue
		}
		f := derived
		if f == "" {
			f = label
		}
		fams[f] = true
	}
	need := 1
	if v.hasAPIModel() || !v.mbomAttestedAll() {
		need = 2
	}
	if len(fams) < need {
		return fmt.Errorf("%d approving reviewer family(ies) outside the MBOM, %d required", len(fams), need)
	}
	return nil
}

// ------------------------------------------------------------------ weights attestation

func (v *V) attestationErr(model interface{}) error {
	att := gm(model, "weights.attestation")
	if att == nil {
		return errors.New("no weight attestation")
	}
	if v.schErr != nil {
		return v.schErr
	}
	e, err := ParseEnvelope(att)
	if err != nil {
		return err
	}
	if e.PayloadType != typeWeights {
		return errors.New("attestation payloadType is wrong")
	}
	pv, err := IsCanonical(e.Payload)
	if err != nil {
		return fmt.Errorf("attestation: %v", err)
	}
	if err := v.schemas.Validate("#/$defs/weightsAttestationBody", pv); err != nil {
		return fmt.Errorf("attestation body: %v", err)
	}
	want := gs(model, "weights.digest.sha256")
	if want == "" || gs(pv, "weights.sha256") != want {
		return errors.New("attested digest differs from the MBOM digest")
	}
	for _, s := range e.Signatures {
		r, _ := role(s.KeyID)
		if r != "provider" {
			continue
		}
		ke := v.in.Keyring[s.KeyID]
		if ke != nil && ke.ValidAt(v.tEval) && VerifyRaw(ke.Key, PAE(e.PayloadType, e.Payload), s.Sig) {
			return nil
		}
	}
	return errors.New("no valid provider: signature under a pinned key")
}

// ------------------------------------------------------------------ Environment

func (v *V) n1() {
	var err error
	models := ga(v.pred, "mbom.models")
	if len(models) == 0 {
		err = errors.New("no models")
	}
	for i, m := range models {
		s := gs(m, "serving")
		if s != "api" && s != "self-hosted" && s != "tee" {
			err = fmt.Errorf("model %d declares no serving mode", i)
			break
		}
	}
	v.set("N1", 1, "structural", err, "every model declares a serving mode")
}

func gm1(m map[string]interface{}, k string) map[string]interface{} {
	r, _ := m[k].(map[string]interface{})
	return r
}

func (v *V) expectedHarness(name, version string) string {
	if !v.in.Expectations.Present || v.in.Expectations.Err != nil {
		return ""
	}
	h := gm1(gm(v.in.Expectations.V, "harness"), name) // version strings contain dots: no dotted path
	s, _ := h[version].(string)
	return s
}

func (v *V) n2() {
	err := func() error {
		if !v.in.Expectations.Present {
			return errors.New("no expectations: nothing external to compare the measured harness to")
		}
		if v.in.Expectations.Err != nil {
			return fmt.Errorf("expectations unreadable: %v", v.in.Expectations.Err)
		}
		var first interface{}
		if v.in.Leaves.Present && v.in.Leaves.Err == nil {
			if ls, ok := v.in.Leaves.V.([]interface{}); ok && len(ls) > 0 {
				first = ls[0]
			}
		}
		src := "leaf 0"
		if first == nil {
			first = gv(v.pred, "transcript.firstLeaf")
			src = "firstLeaf"
		}
		if gs(first, "kind") != "measure" {
			return fmt.Errorf("%s is not a measure leaf", src)
		}
		hd := gs(v.pred, "finder.harness.digest.sha256")
		if hd == "" || gs(first, "harness.sha256") != hd {
			return fmt.Errorf("%s harness digest differs from finder.harness.digest", src)
		}
		exp := v.expectedHarness(gs(v.pred, "finder.harness.name"), gs(v.pred, "finder.harness.version"))
		if exp == "" {
			return fmt.Errorf("no expectation for harness %s %s", gs(v.pred, "finder.harness.name"), gs(v.pred, "finder.harness.version"))
		}
		if exp != hd {
			return errors.New("harness digest differs from the receiver's expectation")
		}
		sd := gs(v.pred, "reproduction.sandbox.digest.sha256")
		if sd == "" || gs(first, "sandbox.sha256") != sd {
			return fmt.Errorf("%s sandbox digest differs from reproduction.sandbox.digest", src)
		}
		for i, m := range ga(v.pred, "mbom.models") {
			if gm(m, "weights.attestation") == nil {
				continue
			}
			if err := v.attestationErr(m); err != nil {
				return fmt.Errorf("model %d (%s): %v", i, gs(m, "name"), err)
			}
		}
		return nil
	}()
	v.set("N2", 2, "external", err, "measure leaf matches the harness expectation and the sandbox digest; weight attestations verify")
}

// quoteBody derives the signed-quote body from the statement (see GAPS.md for the encoding).
func (v *V) quoteBody() ([]byte, error) {
	env := gm(v.pred, "environment")
	if env == nil {
		return nil, errors.New("no environment")
	}
	var ws []string
	for _, m := range ga(v.pred, "mbom.models") {
		d := gs(m, "weights.digest.sha256")
		if d == "" {
			return nil, errors.New("a model has no weight digest to bind")
		}
		ws = append(ws, d)
	}
	sort.Strings(ws)
	wl := []interface{}{}
	for _, w := range ws {
		wl = append(wl, w)
	}
	ms := []string{}
	for _, m := range ga(env, "measures") {
		if s, ok := m.(string); ok {
			ms = append(ms, s)
		}
	}
	sort.Strings(ms)
	msl := []interface{}{}
	for _, m := range ms {
		msl = append(msl, m)
	}
	ek := gs(env, "enclaveKey")
	body := map[string]interface{}{
		"type":        gs(env, "type"),
		"measurement": gv(env, "measurement"),
		"measures":    msl,
		"enclaveKey":  strings.TrimPrefix(ek, "ed25519:"),
		"harness":     gs(v.pred, "finder.harness.digest.sha256"),
		"weights":     wl,
		"sandbox":     gs(v.pred, "reproduction.sandbox.digest.sha256"),
	}
	return Canonical(body)
}

func (v *V) n3() {
	err := func() error {
		env := gm(v.pred, "environment")
		if env == nil {
			return errors.New("no environment section")
		}
		typ := gs(env, "type")
		if typ == "" || typ == "none" {
			return errors.New("environment.type is none")
		}
		if v.hasAPIModel() {
			return errors.New("an API-served model cannot be measured")
		}
		if v.in.NoQuoteVerifier {
			return errors.New("no quote verifier: the verifier accepts no enclave quote")
		}
		if typ != "signed-quote" && typ != "two-operator" {
			return fmt.Errorf("no adapter for environment type %s", typ)
		}
		body, err := v.quoteBody()
		if err != nil {
			return err
		}
		ek, err := parseEdKey(gs(env, "enclaveKey"))
		if err != nil {
			return fmt.Errorf("environment.enclaveKey: %v", err)
		}
		quote := gs(env, "quote")
		if quote == "" {
			return errors.New("no quote")
		}
		var signers []string
		if typ == "signed-quote" {
			signers = []string{"root:" + gs(env, "rootOfTrust")}
			sig, err := base64.StdEncoding.DecodeString(quote)
			if err != nil {
				return errors.New("quote is not base64")
			}
			ke := v.in.Keyring[signers[0]]
			if ke == nil || !ke.ValidAt(v.tEval) {
				return fmt.Errorf("root of trust %s is not pinned (or not valid at t_eval)", signers[0])
			}
			if !VerifyRaw(ke.Key, body, sig) {
				return errors.New("quote does not verify under the pinned root of trust or does not bind the statement's enclave key, harness, weights and sandbox")
			}
		} else {
			cs := ga(env, "coSigners")
			parts := strings.Split(quote, ";")
			seen := map[string]bool{}
			okc := 0
			for _, c := range cs {
				name, _ := c.(string)
				id := name
				if !strings.HasPrefix(id, "root:") {
					id = "root:" + id
				}
				ke := v.in.Keyring[id]
				if ke == nil || !ke.ValidAt(v.tEval) || seen[ke.Str] {
					continue
				}
				for _, p := range parts {
					sig, err := base64.StdEncoding.DecodeString(p)
					if err == nil && VerifyRaw(ke.Key, body, sig) {
						seen[ke.Str] = true
						okc++
						signers = append(signers, id)
						break
					}
				}
			}
			if okc < 2 {
				return fmt.Errorf("two-operator quote verifies under %d distinct pinned co-signer roots, 2 required", okc)
			}
		}
		have := map[string]bool{}
		for _, m := range ga(env, "measures") {
			if s, ok := m.(string); ok {
				have[s] = true
			}
		}
		for _, k := range []string{"weights", "harness", "policy", "sandbox", "signingKey"} {
			if !have[k] {
				return fmt.Errorf("measures does not cover %s", k)
			}
		}
		// allowlist
		if !v.in.Expectations.Present || v.in.Expectations.Err != nil {
			return errors.New("no expectations: no allowlist to check the measurement against")
		}
		hd := gs(v.pred, "finder.harness.digest.sha256")
		mv := gs(env, "measurement.value")
		found := false
		for _, e := range ga(v.in.Expectations.V, "measurements") {
			if gs(e, "type") != typ || gs(e, "value") != mv || gs(e, "harness") != hd {
				continue
			}
			if want := ga(e, "coSigners"); want != nil {
				a, b := strSet(want), strSet(ga(env, "coSigners"))
				if len(a) != len(b) {
					continue
				}
				same := true
				for k := range a {
					if !b[k] {
						same = false
					}
				}
				if !same {
					continue
				}
			}
			found = true
		}
		if !found {
			return errors.New("(type, measurement, harness) is not in the receiver's allowlist")
		}
		for i, m := range ga(v.pred, "mbom.models") {
			if s := gs(m, "serving"); s == "self-hosted" || s == "tee" {
				if err := v.attestationErr(m); err != nil {
					return fmt.Errorf("model %d (%s) has no verified provider attestation: %v", i, gs(m, "name"), err)
				}
			}
		}
		v.enclaveKey = ek
		return nil
	}()
	v.n3OK = err == nil
	v.set("N3", 3, "external", err, "quote verified under the pinned root and binds the statement's key, harness, weights and sandbox; measurement allowlisted")
}

func strSet(a []interface{}) map[string]bool {
	m := map[string]bool{}
	for _, x := range a {
		if s, ok := x.(string); ok {
			m[s] = true
		}
	}
	return m
}

func (v *V) i5() {
	err := func() error {
		if !v.n3OK {
			return errors.New("N3 failed: the enclave key is not derived from a verified quote")
		}
		if v.env == nil {
			return errors.New("no envelope")
		}
		for _, s := range v.env.Signatures {
			if r, _ := role(s.KeyID); r == "enclave" && s.KeyID == v.enclaveKeyID() && VerifyRaw(v.enclaveKey, PAE(v.env.PayloadType, v.env.Payload), s.Sig) {
				return nil
			}
		}
		return errors.New("no enclave: signature verifies under environment.enclaveKey")
	}()
	v.set("I5", 3, "external", err, "enclave co-signature verifies under the key the verified quote binds")
}

// enclaveKeyID is the key id the enclave signature must carry: enclave:<environment.type>:<first 16 characters of the measurement value>.
func (v *V) enclaveKeyID() string {
	m := gs(v.pred, "environment.measurement.value")
	if len(m) > 16 {
		m = m[:16]
	}
	return "enclave:" + gs(v.pred, "environment.type") + ":" + m
}
