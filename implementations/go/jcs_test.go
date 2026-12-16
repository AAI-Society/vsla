package main

import (
	"strings"
	"testing"
)

func mustCanon(t *testing.T, in string) string {
	t.Helper()
	v, err := ParseStrict([]byte(in))
	if err != nil {
		t.Fatalf("parse %q: %v", in, err)
	}
	c, err := Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(c)
}

// RFC 8785 section 3.2.4 sample.
func TestCanonicalRFC8785Sample(t *testing.T) {
	in := `{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
	 "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"/", "literals": [null, true, false]}`
	want := `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`
	if got := mustCanon(t, in); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestCanonicalNumbers(t *testing.T) {
	cases := map[string]string{
		"0": "0", "-0": "0", "1": "1", "1.0": "1", "-1.5": "-1.5", "100": "100", "1e21": "1e+21", "1e20": "100000000000000000000",
		"0.000001": "0.000001", "0.0000001": "1e-7", "123456789012345678": "123456789012345680", "9007199254740993": "9007199254740992",
		"1.7976931348623157e308": "1.7976931348623157e+308", "5e-324": "5e-324", "12e3": "12000", "0.1": "0.1",
	}
	for in, want := range cases {
		if got := mustCanon(t, in); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
}

func TestCanonicalKeysSortByUTF16(t *testing.T) {
	// U+1F600 (surrogate pair D83D DE00) sorts before U+FB33 in UTF-16, after it in UTF-8.
	got := mustCanon(t, `{"\uFB33":1,"\uD83D\uDE00":2,"\u20AC":3,"b":4,"a":5}`)
	want := "{\"a\":5,\"b\":4,\"€\":3,\"😀\":2,\"" + string(rune(0xFB33)) + "\":1}"
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestCanonicalEscapes(t *testing.T) {
	got := mustCanon(t, `"\u0001\u001f\u007f\b\f\t\r\u2028"`)
	want := "\"" + `\u0001\u001f` + "\x7f" + `\b\f\t\r` + string(rune(0x2028)) + "\""
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestStrictParserRejects(t *testing.T) {
	bad := map[string]string{
		"duplicate key":        `{"a":1,"a":2}`,
		"nested duplicate key": `{"x":{"a":1,"b":2,"a":3}}`,
		"lone high surrogate":  `"\ud800"`,
		"lone low surrogate":   `"\udc00"`,
		"high then non-low":    `"\ud800\u0041"`,
		"leading zero":         `01`,
		"trailing data":        `{} x`,
		"trailing comma":       `[1,]`,
		"bare control char":    "\"a\x01b\"",
		"invalid utf8":         "\"\xff\"",
		"unterminated":         `{"a":`,
		"nan":                  `NaN`,
		"overflow":             `1e999`,
		"single quotes":        `{'a':1}`,
	}
	for name, in := range bad {
		if _, err := ParseStrict([]byte(in)); err == nil {
			t.Errorf("%s: accepted %q", name, in)
		}
	}
	if _, err := ParseStrict([]byte(strings.Repeat("[", 100000) + strings.Repeat("]", 100000))); err == nil {
		t.Error("a 100000-deep payload was accepted")
	}
	big := "\"" + strings.Repeat("a", maxPayloadBytes) + "\""
	if _, err := ParseStrict([]byte(big)); err == nil {
		t.Error("a payload over 4 MiB was accepted")
	}
	if v, err := ParseStrict([]byte(`"\ud83d\ude00"`)); err != nil || v.(string) != "😀" {
		t.Errorf("valid surrogate pair rejected: %v", err)
	}
}

func TestIsCanonical(t *testing.T) {
	if _, err := IsCanonical([]byte(`{"a":1,"b":[true,null]}`)); err != nil {
		t.Error(err)
	}
	for _, in := range []string{`{"b":1,"a":2}`, `{"a": 1}`, `{"a":1.0}`, `{"a":"\u0041"}`, `{"a":1e2}`} {
		if _, err := IsCanonical([]byte(in)); err == nil {
			t.Errorf("%s accepted as canonical", in)
		}
	}
}
