package main

// DSSE: pre-authentication encoding, envelopes, keyring, Ed25519 verification.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func PAE(payloadType string, payload []byte) []byte {
	var b []byte
	b = append(b, "DSSEv1 "...)
	b = append(b, strconv.Itoa(len(payloadType))...)
	b = append(b, ' ')
	b = append(b, payloadType...)
	b = append(b, ' ')
	b = append(b, strconv.Itoa(len(payload))...)
	b = append(b, ' ')
	b = append(b, payload...)
	return b
}

type Signature struct {
	KeyID string
	Sig   []byte
}

type Envelope struct {
	PayloadType string
	Payload     []byte
	Signatures  []Signature
	Raw         map[string]interface{}
}

// ParseEnvelope decodes a DSSE envelope value (already parsed JSON).
func ParseEnvelope(v interface{}) (*Envelope, error) {
	m, ok := v.(map[string]interface{})
	if !ok {
		return nil, errors.New("envelope is not an object")
	}
	pt, ok := m["payloadType"].(string)
	if !ok {
		return nil, errors.New("payloadType missing")
	}
	ps, ok := m["payload"].(string)
	if !ok {
		return nil, errors.New("payload missing")
	}
	pb, err := base64.StdEncoding.DecodeString(ps)
	if err != nil {
		return nil, fmt.Errorf("payload is not base64: %v", err)
	}
	sl, ok := m["signatures"].([]interface{})
	if !ok || len(sl) == 0 {
		return nil, errors.New("signatures missing")
	}
	e := &Envelope{PayloadType: pt, Payload: pb, Raw: m}
	for _, s := range sl {
		sm, ok := s.(map[string]interface{})
		if !ok {
			continue // a junk entry must not veto a valid signature
		}
		kid, ok1 := sm["keyid"].(string)
		sg, ok2 := sm["sig"].(string)
		if !ok1 || !ok2 {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(sg)
		if err != nil {
			raw = nil
		}
		e.Signatures = append(e.Signatures, Signature{kid, raw})
	}
	return e, nil
}

// KeyEntry is a pinned public key with an optional validity window.
type KeyEntry struct {
	ID        string
	Str       string // "ed25519:<hex>"
	Key       ed25519.PublicKey
	NotBefore *time.Time
	NotAfter  *time.Time
}

type Keyring map[string]*KeyEntry

func parseEdKey(s string) (ed25519.PublicKey, error) {
	if !strings.HasPrefix(s, "ed25519:") {
		return nil, errors.New("not an ed25519: key")
	}
	b, err := hex.DecodeString(s[len("ed25519:"):])
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("bad ed25519 key")
	}
	return ed25519.PublicKey(b), nil
}

// LoadKeyring reads {"role:name": "ed25519:<hex>"} or {"role:name": {"public": "ed25519:<hex>", "validFrom": RFC 3339, "revokedAt": RFC 3339}}
// (verification.md, Keyring). A key is usable at t when validFrom <= t < revokedAt.
func LoadKeyring(v interface{}) (Keyring, error) {
	m, ok := v.(map[string]interface{})
	if !ok {
		return nil, errors.New("keyring is not an object")
	}
	kr := Keyring{}
	for id, raw := range m {
		var ks string
		var nb, na *time.Time
		switch t := raw.(type) {
		case string:
			ks = t
		case map[string]interface{}:
			ks, _ = t["public"].(string)
			if s, ok := t["validFrom"].(string); ok {
				if tt, err := time.Parse(time.RFC3339, s); err == nil {
					nb = &tt
				}
			}
			if s, ok := t["revokedAt"].(string); ok {
				if tt, err := time.Parse(time.RFC3339, s); err == nil {
					na = &tt
				}
			}
		}
		pk, err := parseEdKey(ks)
		if err != nil {
			continue
		}
		kr[id] = &KeyEntry{ID: id, Str: ks, Key: pk, NotBefore: nb, NotAfter: na}
	}
	return kr, nil
}

func (k *KeyEntry) ValidAt(t time.Time) bool {
	if k.NotBefore != nil && t.Before(*k.NotBefore) {
		return false
	}
	if k.NotAfter != nil && !t.Before(*k.NotAfter) {
		return false
	}
	return true
}

func role(keyid string) (string, string) {
	i := strings.IndexByte(keyid, ':')
	if i < 0 {
		return keyid, ""
	}
	return keyid[:i], keyid[i+1:]
}

// VerifyRaw checks an Ed25519 signature over msg.
func VerifyRaw(pk ed25519.PublicKey, msg, sig []byte) bool {
	return len(pk) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && ed25519.Verify(pk, msg, sig)
}

// VerifyDSSE checks that sig (any signature in e with keyid) verifies under pk.
func (e *Envelope) VerifyKeyid(keyid string, pk ed25519.PublicKey) bool {
	msg := PAE(e.PayloadType, e.Payload)
	for _, s := range e.Signatures {
		if s.KeyID == keyid && VerifyRaw(pk, msg, s.Sig) {
			return true
		}
	}
	return false
}
