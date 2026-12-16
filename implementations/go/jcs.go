package main

// Strict JSON parsing and RFC 8785 (JCS) canonical serialisation.
//
// The parser is strict in the ways spec/v1.0/provenance.md demands of signed
// payloads: no duplicate object keys, no lone surrogates, valid UTF-8, a size
// limit and a nesting limit. Values are decoded to: nil, bool, float64, string,
// []interface{} and map[string]interface{}.

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxPayloadBytes = 4 << 20 // 4 MiB (provenance.md, Canonical JSON)
	maxDepth        = 64      // "nests deeper than the parser allows" (value chosen here, see GAPS.md)
)

type parser struct {
	b     []byte
	i     int
	depth int
}

// ParseStrict parses b as one JSON value under the strict rules above.
func ParseStrict(b []byte) (interface{}, error) {
	if len(b) > maxPayloadBytes {
		return nil, errors.New("exceeds 4 MiB")
	}
	if !utf8.Valid(b) {
		return nil, errors.New("invalid UTF-8")
	}
	p := &parser{b: b}
	p.ws()
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.b) {
		return nil, fmt.Errorf("trailing data at offset %d", p.i)
	}
	return v, nil
}

func (p *parser) ws() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) value() (interface{}, error) {
	if p.i >= len(p.b) {
		return nil, errors.New("unexpected end")
	}
	switch c := p.b[p.i]; {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		return p.str()
	case c == 't':
		return p.lit("true", true)
	case c == 'f':
		return p.lit("false", false)
	case c == 'n':
		return p.lit("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.num()
	}
	return nil, fmt.Errorf("unexpected byte %q at offset %d", p.b[p.i], p.i)
}

func (p *parser) lit(s string, v interface{}) (interface{}, error) {
	if strings.HasPrefix(string(p.b[p.i:min(len(p.b), p.i+len(s))]), s) {
		p.i += len(s)
		return v, nil
	}
	return nil, fmt.Errorf("bad literal at offset %d", p.i)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (p *parser) num() (interface{}, error) {
	st := p.i
	if p.b[p.i] == '-' {
		p.i++
	}
	if p.i >= len(p.b) {
		return nil, errors.New("bad number")
	}
	if p.b[p.i] == '0' {
		p.i++
	} else if p.b[p.i] >= '1' && p.b[p.i] <= '9' {
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
		}
	} else {
		return nil, errors.New("bad number")
	}
	if p.i < len(p.b) && p.b[p.i] == '.' {
		p.i++
		d := 0
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
			d++
		}
		if d == 0 {
			return nil, errors.New("bad number")
		}
	}
	if p.i < len(p.b) && (p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		p.i++
		if p.i < len(p.b) && (p.b[p.i] == '+' || p.b[p.i] == '-') {
			p.i++
		}
		d := 0
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
			d++
		}
		if d == 0 {
			return nil, errors.New("bad number")
		}
	}
	f, err := strconv.ParseFloat(string(p.b[st:p.i]), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return nil, errors.New("number out of range")
	}
	return f, nil
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range b[:4] {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	return r, true
}

func (p *parser) str() (string, error) {
	p.i++ // opening quote
	var sb strings.Builder
	for {
		if p.i >= len(p.b) {
			return "", errors.New("unterminated string")
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			p.i++
			return sb.String(), nil
		case c < 0x20:
			return "", errors.New("control character in string")
		case c == '\\':
			p.i++
			if p.i >= len(p.b) {
				return "", errors.New("bad escape")
			}
			e := p.b[p.i]
			p.i++
			switch e {
			case '"', '\\', '/':
				sb.WriteByte(e)
			case 'b':
				sb.WriteByte('\b')
			case 'f':
				sb.WriteByte('\f')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case 'u':
				r, ok := hex4(p.b[p.i:])
				if !ok {
					return "", errors.New("bad \\u escape")
				}
				p.i += 4
				if utf16.IsSurrogate(r) {
					if r >= 0xDC00 {
						return "", errors.New("lone low surrogate")
					}
					if p.i+6 <= len(p.b) && p.b[p.i] == '\\' && p.b[p.i+1] == 'u' {
						r2, ok2 := hex4(p.b[p.i+2:])
						if ok2 && r2 >= 0xDC00 && r2 <= 0xDFFF {
							p.i += 6
							sb.WriteRune(utf16.DecodeRune(r, r2))
							continue
						}
					}
					return "", errors.New("lone high surrogate")
				}
				sb.WriteRune(r)
			default:
				return "", errors.New("bad escape")
			}
		default:
			sb.WriteByte(c)
			p.i++
		}
	}
}

func (p *parser) array() (interface{}, error) {
	p.depth++
	if p.depth > maxDepth {
		return nil, errors.New("nesting too deep")
	}
	defer func() { p.depth-- }()
	p.i++
	out := []interface{}{}
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == ']' {
		p.i++
		return out, nil
	}
	for {
		p.ws()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.ws()
		if p.i >= len(p.b) {
			return nil, errors.New("unterminated array")
		}
		if p.b[p.i] == ',' {
			p.i++
			continue
		}
		if p.b[p.i] == ']' {
			p.i++
			return out, nil
		}
		return nil, errors.New("bad array")
	}
}

func (p *parser) object() (interface{}, error) {
	p.depth++
	if p.depth > maxDepth {
		return nil, errors.New("nesting too deep")
	}
	defer func() { p.depth-- }()
	p.i++
	out := map[string]interface{}{}
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == '}' {
		p.i++
		return out, nil
	}
	for {
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != '"' {
			return nil, errors.New("object key expected")
		}
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("duplicate key %q", k)
		}
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != ':' {
			return nil, errors.New("colon expected")
		}
		p.i++
		p.ws()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out[k] = v
		p.ws()
		if p.i >= len(p.b) {
			return nil, errors.New("unterminated object")
		}
		if p.b[p.i] == ',' {
			p.i++
			continue
		}
		if p.b[p.i] == '}' {
			p.i++
			return out, nil
		}
		return nil, errors.New("bad object")
	}
}

// ---------------------------------------------------------------- canonical

// Canonical returns the RFC 8785 serialisation of v.
func Canonical(v interface{}) ([]byte, error) {
	var sb strings.Builder
	if err := canon(&sb, v, 0); err != nil {
		return nil, err
	}
	return []byte(sb.String()), nil
}

func canon(sb *strings.Builder, v interface{}, depth int) error {
	if depth > maxDepth*2 {
		return errors.New("nesting too deep")
	}
	switch t := v.(type) {
	case nil:
		sb.WriteString("null")
	case bool:
		if t {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case float64:
		s, err := esNumber(t)
		if err != nil {
			return err
		}
		sb.WriteString(s)
	case string:
		return canonString(sb, t)
	case []interface{}:
		sb.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := canon(sb, e, depth+1); err != nil {
				return err
			}
		}
		sb.WriteByte(']')
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := canonString(sb, k); err != nil {
				return err
			}
			sb.WriteByte(':')
			if err := canon(sb, t[k], depth+1); err != nil {
				return err
			}
		}
		sb.WriteByte('}')
	default:
		return fmt.Errorf("unsupported type %T", v)
	}
	return nil
}

func utf16Less(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func canonString(sb *strings.Builder, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("invalid UTF-8 in string")
	}
	sb.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			sb.WriteString("\\\"")
		case r == '\\':
			sb.WriteString("\\\\")
		case r == '\b':
			sb.WriteString("\\b")
		case r == '\t':
			sb.WriteString("\\t")
		case r == '\n':
			sb.WriteString("\\n")
		case r == '\f':
			sb.WriteString("\\f")
		case r == '\r':
			sb.WriteString("\\r")
		case r < 0x20:
			fmt.Fprintf(sb, "\\u%04x", r)
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
	return nil
}

// esNumber formats a float64 as ECMAScript Number::toString (RFC 8785 section 3.2.2.3).
func esNumber(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", errors.New("non-finite number")
	}
	if f == 0 {
		return "0", nil
	}
	neg := f < 0
	if neg {
		f = -f
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // d[.ddd]e+XX
	mant, expS := e, ""
	if i := strings.IndexByte(e, 'e'); i >= 0 {
		mant, expS = e[:i], e[i+1:]
	}
	ex, _ := strconv.Atoi(expS)
	digits := strings.Replace(mant, ".", "", 1)
	k := len(digits)
	n := ex + 1
	var out string
	switch {
	case k <= n && n <= 21:
		out = digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		out = digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		out = "0." + strings.Repeat("0", -n) + digits
	default:
		sign := "+"
		if n-1 < 0 {
			sign = "-"
		}
		a := n - 1
		if a < 0 {
			a = -a
		}
		if k == 1 {
			out = digits + "e" + sign + strconv.Itoa(a)
		} else {
			out = digits[:1] + "." + digits[1:] + "e" + sign + strconv.Itoa(a)
		}
	}
	if neg {
		out = "-" + out
	}
	return out, nil
}

// IsCanonical reports whether b parses strictly and re-serialises to itself.
func IsCanonical(b []byte) (interface{}, error) {
	v, err := ParseStrict(b)
	if err != nil {
		return nil, err
	}
	c, err := Canonical(v)
	if err != nil {
		return nil, err
	}
	if string(c) != string(b) {
		return v, errors.New("payload is not byte-canonical RFC 8785")
	}
	return v, nil
}
