package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func newL3(t *testing.T) *fx {
	f := newFx(t, "finding-l3.dsse.json")
	kr := exLoad(t, "keyring.json").(map[string]interface{})
	for _, k := range []string{"root:example-root-of-trust", "provider:qwen"} {
		f.keyset[k] = kr[k]
	}
	return f
}

func TestN3QuoteBindsStatementAndEnclaveSignatureNeedsTheEnclave(t *testing.T) {
	f := newL3(t)
	in := f.inputs()
	in.Expectations = Opt{Present: true, V: exLoad(t, "expectations.json")}
	r := Verify(in)
	if !checkOf(r, "N3").OK || !checkOf(r, "N2").OK {
		t.Fatalf("N3: %s | N2: %s", checkOf(r, "N3").Detail, checkOf(r, "N2").Detail)
	}
	// the statement was re-signed by a test finder key: the original enclave co-signature no longer covers it
	if checkOf(r, "I5").OK {
		t.Error("I5 passed although the enclave signed a different payload")
	}
	if !strings.Contains(r.Summary, "signed-quote") {
		t.Errorf("summary %q", r.Summary)
	}
	cases := map[string]func(*fx){
		"harness digest":     func(f *fx) { f.set("predicate.finder.harness.digest.sha256", strings.Repeat("1", 64)) },
		"weight digest":      func(f *fx) { f.set("predicate.mbom.models.0.weights.digest.sha256", strings.Repeat("2", 64)) },
		"sandbox digest":     func(f *fx) { f.set("predicate.reproduction.sandbox.digest.sha256", strings.Repeat("3", 64)) },
		"enclave key":        func(f *fx) { f.set("predicate.environment.enclaveKey", "ed25519:"+strings.Repeat("4", 64)) },
		"measurement":        func(f *fx) { f.set("predicate.environment.measurement.value", strings.Repeat("5", 96)) },
		"measures dropped":   func(f *fx) { f.set("predicate.environment.measures", []interface{}{"weights", "harness"}) },
		"type none":          func(f *fx) { f.set("predicate.environment.type", "none") },
		"type sev-snp":       func(f *fx) { f.set("predicate.environment.type", "sev-snp") },
		"api-served model":   func(f *fx) { f.set("predicate.mbom.models.1.serving", "api") },
		"unmeasured weights": func(f *fx) { f.set("predicate.mbom.models.1.weights", map[string]interface{}{"unmeasured": true}) },
	}
	for name, mut := range cases {
		g := newL3(t)
		mut(g)
		gi := g.inputs()
		gi.Expectations = Opt{Present: true, V: exLoad(t, "expectations.json")}
		if c := checkOf(Verify(gi), "N3"); c.OK {
			t.Errorf("%s: N3 passed", name)
		}
	}
	// no verifier for quotes, no allowlist entry, no root pinned
	in2 := f.inputs()
	in2.Expectations = Opt{Present: true, V: exLoad(t, "expectations.json")}
	in2.NoQuoteVerifier = true
	if checkOf(Verify(in2), "N3").OK {
		t.Error("N3 passed with no quote verifier")
	}
	in3 := f.inputs()
	in3.Expectations = Opt{Present: true, V: map[string]interface{}{"harness": exLoad(t, "expectations.json").(map[string]interface{})["harness"], "measurements": []interface{}{}}}
	if checkOf(Verify(in3), "N3").OK {
		t.Error("N3 passed with an empty allowlist")
	}
	delete(f.keyset, "root:example-root-of-trust")
	in4 := f.inputs()
	in4.Expectations = Opt{Present: true, V: exLoad(t, "expectations.json")}
	if checkOf(Verify(in4), "N3").OK {
		t.Error("N3 passed with the root of trust unpinned")
	}
}

func TestN2NeedsAnExpectationAndAMatchingHarness(t *testing.T) {
	f := newFx(t, "finding-l1.dsse.json")
	in := f.inputs()
	in.Expectations = Opt{}
	if checkOf(Verify(in), "N2").OK {
		t.Error("N2 passed without an expectation")
	}
	in.Expectations = Opt{Present: true, V: map[string]interface{}{"harness": map[string]interface{}{"qudisclose": map[string]interface{}{"0.2.0": strings.Repeat("a", 64)}}}}
	if checkOf(Verify(in), "N2").OK {
		t.Error("N2 passed against another harness digest")
	}
	f.set("predicate.finder.harness.version", "9.9.9")
	in = f.inputs()
	in.Expectations = Opt{Present: true, V: exLoad(t, "expectations.json")}
	if checkOf(Verify(in), "N2").OK {
		t.Error("N2 passed for a version with no expectation")
	}
	// without leaves the statement's firstLeaf is used
	g := newFx(t, "finding-l1.dsse.json")
	gi := g.inputs()
	gi.Leaves = Opt{}
	if c := checkOf(Verify(gi), "N2"); !c.OK {
		t.Errorf("firstLeaf: %s", c.Detail)
	}
}

func TestEmbeddedSchemaIsTheSpecSchema(t *testing.T) {
	b, err := os.ReadFile("../../schema/vsla-provenance-v1.schema.json")
	if err != nil {
		t.Skip("spec schema not present")
	}
	if !bytes.Equal(b, embeddedSchema) {
		t.Error("go/schemadata is out of date with schema/vsla-provenance-v1.schema.json")
	}
}

func TestFamilyDerivationIgnoresLabels(t *testing.T) {
	cases := map[[2]string]string{
		{"anthropic", "claude-opus-5-5"}: "claude", {"meta", "llama-3.3-70b-instruct"}: "llama", {"mistralai", "mistral-large"}: "mistral",
		{"local", "my-qwen-finetune"}: "qwen", {"openai", "gpt-5"}: "gpt", {"google", "gemini-2"}: "gemini", {"x", "unknown"}: "",
		{"qwen", "repro-13b"}: "qwen",
	}
	for in, want := range cases {
		if got := DeriveFamily(in[0], in[1]); got != want {
			t.Errorf("%v: got %q want %q", in, got, want)
		}
	}
}
