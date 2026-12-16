package main

import (
	"errors"
	"os"
	"time"
)

// Opt is one optional JSON input file.
type Opt struct {
	Present bool
	V       interface{}
	Err     error
}

func LoadOpt(path string) Opt {
	if path == "" {
		return Opt{}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Opt{Present: true, Err: err}
	}
	v, err := ParseStrict(b)
	if err != nil {
		return Opt{Present: true, Err: err}
	}
	return Opt{Present: true, V: v}
}

// Inputs is everything a verification is a function of (verification.md, Procedure).
type Inputs struct {
	Envelope    []byte
	EnvelopeErr error
	Keyring     Keyring
	KeyringErr  error

	Expectations Opt
	Report       Opt
	Leaves       Opt
	Receipt      Opt
	Reexec       Opt
	Ledger       Opt
	Required     Opt // ledger entries this verifier itself countersigned
	OutcomeLog   Opt

	Intake      string
	PlatformKey string

	RequireAnchor      bool
	RequireLeaves      bool
	AcceptTimestamp    bool
	NoQuoteVerifier    bool
	RequireCommitments bool
	RequireIsolation   string

	Now  time.Time
	Skew time.Duration

	LastRoot  string // root of the ledger this receiver was shown last time, over LastCount entries
	LastCount int
	HasLast   bool

	Floors Floors
	Schema []byte // override of the embedded schema
}

func (in *Inputs) defaults() {
	if in.Now.IsZero() {
		in.Now = time.Now().UTC()
	}
	if in.Skew == 0 {
		in.Skew = DefaultSkew
	}
	if in.Floors == (Floors{}) {
		in.Floors = DefaultFloors
	}
	if in.Keyring == nil {
		in.Keyring = Keyring{}
	}
	if in.EnvelopeBytes() == nil && in.EnvelopeErr == nil {
		in.EnvelopeErr = errors.New("no envelope")
	}
}

func (in *Inputs) EnvelopeBytes() []byte { return in.Envelope }

// DefaultSkew is the clock skew allowance. The specification uses "now + skew" (V-7, I3, E3) and gives no value;
// see GAPS.md. The shipped examples need at least 6 minutes.
const DefaultSkew = 10 * time.Minute
