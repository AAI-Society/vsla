package main

import (
	"strings"
	"testing"
)

func patchWorld(t *testing.T, mut func(rec map[string]interface{})) *Result {
	f := newFx(t, "patch-l2.dsse.json")
	kr := exLoad(t, "keyring.json").(map[string]interface{})
	f.keyset["provider:qwen"] = kr["provider:qwen"]
	in := f.inputs()
	rec := exLoad(t, "reexecution-patch.json").(map[string]interface{})
	if mut != nil {
		mut(rec)
	}
	in.Reexec = Opt{Present: true, V: rec}
	return Verify(in)
}

func reviewers(rec map[string]interface{}) []interface{} {
	return rec["review"].(map[string]interface{})["reviewers"].([]interface{})
}

func TestE8ReceiverReviewRules(t *testing.T) {
	if r := patchWorld(t, nil); !checkOf(r, "E7").OK || !checkOf(r, "E8").OK {
		t.Fatalf("baseline E7=%s E8=%s", checkOf(r, "E7").Detail, checkOf(r, "E8").Detail)
	}
	bad := map[string]func(map[string]interface{}){
		"one reviewer only (API-served model in MBOM needs two)": func(rec map[string]interface{}) {
			rec["review"].(map[string]interface{})["reviewers"] = reviewers(rec)[:1]
		},
		"reviewer did not approve": func(rec map[string]interface{}) { reviewers(rec)[1].(map[string]interface{})["approved"] = false },
		"reviewer without version": func(rec map[string]interface{}) { delete(reviewers(rec)[1].(map[string]interface{}), "version") },
		"reviewer is of a declared family, mislabelled": func(rec map[string]interface{}) {
			r := reviewers(rec)[1].(map[string]interface{})
			r["provider"], r["model"], r["family"] = "anthropic", "claude-sonnet", "mistral"
		},
		"two reviewers of one family": func(rec map[string]interface{}) {
			r := reviewers(rec)[1].(map[string]interface{})
			r["provider"], r["model"], r["family"] = "meta", "llama-3.1-8b", "llama"
		},
		"distinctFamily false":    func(rec map[string]interface{}) { rec["review"].(map[string]interface{})["distinctFamily"] = false },
		"approved false":          func(rec map[string]interface{}) { rec["review"].(map[string]interface{})["approved"] = false },
		"no reviewers list":       func(rec map[string]interface{}) { delete(rec["review"].(map[string]interface{}), "reviewers") },
		"receiver scope is mixed": func(rec map[string]interface{}) { rec["scope"] = "mixed" },
		"no review at all":        func(rec map[string]interface{}) { delete(rec, "review") },
	}
	for name, mut := range bad {
		if r := patchWorld(t, mut); checkOf(r, "E8").OK {
			t.Errorf("%s: E8 passed", name)
		}
	}
	// the finder's own review never satisfies E8
	if r := patchWorld(t, func(rec map[string]interface{}) { delete(rec, "review") }); strings.Contains(checkOf(r, "E8").Detail, "finder") && checkOf(r, "E8").OK {
		t.Error("finder review satisfied E8")
	}
	// the patch track's E7 needs applied, reproductionPasses, suitePasses
	if r := patchWorld(t, func(rec map[string]interface{}) { rec["suitePasses"] = false }); checkOf(r, "E7").OK {
		t.Error("E7 passed with suitePasses false")
	}
	// E8 is not applicable on the Finding track
	f := newFx(t, "finding-l1.dsse.json")
	if c := checkOf(Verify(f.inputs()), "E8"); !c.OK {
		t.Error("E8 should be vacuous on the Finding track")
	}
}
