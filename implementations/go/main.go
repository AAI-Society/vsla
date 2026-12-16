package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const usage = `usage: vslaverify ENVELOPE --keyring FILE [--expectations FILE] [--report FILE] [--leaves FILE]
                  [--receipt FILE] [--reexec FILE] [--ledger FILE] [--intake URL] [--platform-key KEYID]
                  [--require-anchor] [--require-leaves] [--now RFC3339]
extra policy knobs:
                  [--accept-timestamp-anchor] [--require-isolation CLASS] [--required-entries FILE]
                  [--outcome-log FILE] [--require-commitments] [--no-quote-verifier] [--skew SECONDS]
                  [--last-ledger ROOT:COUNT] [--pretty]
       vslaverify --run-negative VECTORS_DIR DESCRIPTORS_JSON [--now RFC3339]`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	in := &Inputs{}
	var envPath, keyring string
	var paths = map[string]string{}
	pretty := false
	var negDir, negDesc string
	valueFlags := map[string]bool{"--keyring": true, "--expectations": true, "--report": true, "--leaves": true, "--receipt": true,
		"--reexec": true, "--ledger": true, "--intake": true, "--platform-key": true, "--now": true, "--require-isolation": true,
		"--required-entries": true, "--outcome-log": true, "--skew": true, "--last-ledger": true, "--schema": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--run-negative" {
			if i+2 >= len(args) {
				fmt.Fprintln(os.Stderr, usage)
				return 2
			}
			negDir, negDesc = args[i+1], args[i+2]
			i += 2
			continue
		}
		if !strings.HasPrefix(a, "--") {
			if envPath != "" {
				fmt.Fprintln(os.Stderr, "unexpected argument", a)
				return 2
			}
			envPath = a
			continue
		}
		if valueFlags[a] {
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, usage)
				return 2
			}
			paths[a] = args[i+1]
			i++
			continue
		}
		switch a {
		case "--require-anchor":
			in.RequireAnchor = true
		case "--require-leaves":
			in.RequireLeaves = true
		case "--accept-timestamp-anchor":
			in.AcceptTimestamp = true
		case "--require-commitments":
			in.RequireCommitments = true
		case "--no-quote-verifier":
			in.NoQuoteVerifier = true
		case "--pretty":
			pretty = true
		default:
			fmt.Fprintln(os.Stderr, "unknown option", a)
			fmt.Fprintln(os.Stderr, usage)
			return 2
		}
	}
	if s, ok := paths["--now"]; ok {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad --now:", err)
			return 2
		}
		in.Now = t.UTC()
	}
	if negDir != "" {
		return runNegative(negDir, negDesc, in.Now)
	}
	if envPath == "" || paths["--keyring"] == "" {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	keyring = paths["--keyring"]
	b, err := os.ReadFile(envPath)
	in.Envelope, in.EnvelopeErr = b, err
	kv := LoadOpt(keyring)
	if kv.Err != nil {
		in.KeyringErr = kv.Err
	} else if kr, err := LoadKeyring(kv.V); err != nil {
		in.KeyringErr = err
	} else {
		in.Keyring = kr
	}
	in.Expectations = LoadOpt(paths["--expectations"])
	in.Report = LoadOpt(paths["--report"])
	in.Leaves = LoadOpt(paths["--leaves"])
	in.Receipt = LoadOpt(paths["--receipt"])
	in.Reexec = LoadOpt(paths["--reexec"])
	in.Ledger = LoadOpt(paths["--ledger"])
	in.Required = LoadOpt(paths["--required-entries"])
	in.OutcomeLog = LoadOpt(paths["--outcome-log"])
	in.Intake = paths["--intake"]
	in.PlatformKey = paths["--platform-key"]
	in.RequireIsolation = paths["--require-isolation"]
	if s := paths["--skew"]; s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad --skew")
			return 2
		}
		in.Skew = time.Duration(n) * time.Second
	}
	if s := paths["--last-ledger"]; s != "" {
		p := strings.SplitN(s, ":", 2)
		if len(p) != 2 {
			fmt.Fprintln(os.Stderr, "bad --last-ledger, want ROOT:COUNT")
			return 2
		}
		n, err := strconv.Atoi(p[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad --last-ledger count")
			return 2
		}
		in.LastRoot, in.LastCount, in.HasLast = p[0], n, true
	}
	if p := paths["--schema"]; p != "" {
		in.Schema, _ = os.ReadFile(p)
	}
	res := Verify(in)
	return emit(res, pretty)
}

func emit(res *Result, pretty bool) int {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(res); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	os.Stdout.Write(buf.Bytes())
	return 0
}

// ------------------------------------------------------------------ negative vectors

func runNegative(dir, descPath string, now time.Time) int {
	db, err := os.ReadFile(descPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	dv, err := ParseStrict(db)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if now.IsZero() {
		now, _ = time.Parse(time.RFC3339, "2026-10-30T14:00:00Z")
	}
	vecs := ga(dv, "vectors")
	fails := 0
	for _, d := range vecs {
		id := gs(d, "id")
		ib, err := os.ReadFile(filepath.Join(dir, id+".inputs.json"))
		if err != nil {
			fmt.Printf("%s  ERROR no inputs: %v\n", id, err)
			fails++
			continue
		}
		iv, _ := ParseStrict(ib)
		in := &Inputs{Now: now, RequireAnchor: true}
		in.Envelope, in.EnvelopeErr = readFile(filepath.Join(dir, id+".dsse.json"))
		kv := LoadOpt(filepath.Join(dir, id+".keyring.json"))
		if kv.Err == nil {
			in.Keyring, _ = LoadKeyring(kv.V)
		}
		file := func(k string) Opt {
			if p := gs(iv, "files."+k); p != "" {
				return LoadOpt(filepath.Join(dir, p))
			}
			return Opt{}
		}
		in.Expectations = file("expectations")
		in.Report = file("report")
		in.Leaves = file("leaves")
		in.Receipt = file("receipt")
		in.Reexec = file("reexecution")
		in.Ledger = file("ledger_entries")
		in.Intake = gs(iv, "options.expected_intake")
		in.NoQuoteVerifier = gb(iv, "options.no_quote_verifier")
		res := Verify(in)
		wantV, _ := gn(d, "expect.verified")
		var missing []string
		failed := map[string]bool{}
		for _, f := range res.FailedIDs() {
			failed[f] = true
		}
		for _, f := range ga(d, "expect.fails") {
			if s, _ := f.(string); !failed[s] {
				missing = append(missing, s)
			}
		}
		pass := res.Verified == int(wantV) && len(missing) == 0
		status := "PASS"
		if !pass {
			status = "FAIL"
			fails++
		}
		var fl []string
		for k := range failed {
			fl = append(fl, k)
		}
		sort.Strings(fl)
		var want []string
		for _, f := range ga(d, "expect.fails") {
			want = append(want, f.(string))
		}
		fmt.Printf("%s  %s  expected verified=%d fails>=%v  actual verified=%d failed=%v", id, status, int(wantV), want, res.Verified, fl)
		if len(missing) > 0 {
			fmt.Printf("  MISSING=%v", missing)
		}
		fmt.Println()
	}
	fmt.Printf("%d of %d vectors pass\n", len(vecs)-fails, len(vecs))
	if fails > 0 {
		return 1
	}
	return 0
}

func readFile(p string) ([]byte, error) { return os.ReadFile(p) }
