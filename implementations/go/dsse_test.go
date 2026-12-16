package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestPAE(t *testing.T) {
	got := string(PAE("http://example.com/HelloWorld", []byte("hello world")))
	if want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if got := string(PAE("", nil)); got != "DSSEv1 0  0 " {
		t.Fatalf("empty PAE %q", got)
	}
}

func testKey(seed byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	s := make([]byte, 32)
	for i := range s {
		s[i] = seed
	}
	k := ed25519.NewKeyFromSeed(s)
	return k.Public().(ed25519.PublicKey), k
}

func signEnv(typ string, payload []byte, keyid string, k ed25519.PrivateKey) map[string]interface{} {
	return map[string]interface{}{
		"payloadType": typ, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []interface{}{map[string]interface{}{"keyid": keyid, "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(k, PAE(typ, payload)))}},
	}
}

func TestDSSERoundTripAndFailures(t *testing.T) {
	pub, priv := testKey(1)
	pub2, _ := testKey(2)
	env := signEnv("application/x", []byte(`{"a":1}`), "finder:x", priv)
	e, err := ParseEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	if !e.VerifyKeyid("finder:x", pub) {
		t.Error("valid signature rejected")
	}
	if e.VerifyKeyid("finder:x", pub2) {
		t.Error("signature verified under the wrong key")
	}
	if e.VerifyKeyid("finder:y", pub) {
		t.Error("signature verified under another keyid")
	}
	e.PayloadType = "application/y"
	if e.VerifyKeyid("finder:x", pub) {
		t.Error("payloadType is not bound by the signature")
	}
	env["signatures"] = append([]interface{}{map[string]interface{}{"keyid": "finder:x", "sig": "!!notbase64"}, 5.0, map[string]interface{}{"keyid": "finder:x"}}, env["signatures"].([]interface{})...)
	e, err = ParseEnvelope(env)
	if err != nil || !e.VerifyKeyid("finder:x", pub) {
		t.Error("junk signature vetoed a valid one")
	}
	for _, bad := range []interface{}{nil, "x", map[string]interface{}{}, map[string]interface{}{"payloadType": "a", "payload": "***", "signatures": []interface{}{}}} {
		if _, err := ParseEnvelope(bad); err == nil {
			t.Errorf("accepted malformed envelope %v", bad)
		}
	}
}

func TestKeyring(t *testing.T) {
	pub, _ := testKey(3)
	kr, err := LoadKeyring(map[string]interface{}{
		"finder:a": "ed25519:" + hex.EncodeToString(pub),
		"finder:b": "ed25519:zz",
		"finder:c": map[string]interface{}{"public": "ed25519:" + hex.EncodeToString(pub), "validFrom": "2026-01-01T00:00:00Z", "revokedAt": "2026-06-01T00:00:00Z"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if kr["finder:b"] != nil || kr["finder:a"] == nil {
		t.Error("malformed key pinned or valid key dropped")
	}
	c := kr["finder:c"]
	if c == nil || c.ValidAt(mustT("2025-12-31T00:00:00Z")) || !c.ValidAt(mustT("2026-03-01T00:00:00Z")) || c.ValidAt(mustT("2026-06-02T00:00:00Z")) {
		t.Error("validity window not applied")
	}
}
