package main

import (
	"strconv"
	"strings"
	"time"
)

// gv walks a dotted path through maps and arrays (integer segments index arrays).
func gv(v interface{}, path string) interface{} {
	if path == "" {
		return v
	}
	for _, seg := range strings.Split(path, ".") {
		switch t := v.(type) {
		case map[string]interface{}:
			x, ok := t[seg]
			if !ok {
				return nil
			}
			v = x
		case []interface{}:
			i, err := strconv.Atoi(seg)
			if err != nil || i < 0 || i >= len(t) {
				return nil
			}
			v = t[i]
		default:
			return nil
		}
	}
	return v
}

func gs(v interface{}, path string) string {
	s, _ := gv(v, path).(string)
	return s
}
func gm(v interface{}, path string) map[string]interface{} {
	m, _ := gv(v, path).(map[string]interface{})
	return m
}
func ga(v interface{}, path string) []interface{} {
	a, _ := gv(v, path).([]interface{})
	return a
}
func gb(v interface{}, path string) bool {
	b, _ := gv(v, path).(bool)
	return b
}
func has(v interface{}, path string) bool { return gv(v, path) != nil }
func gn(v interface{}, path string) (float64, bool) {
	f, ok := gv(v, path).(float64)
	return f, ok
}

func parseT(s string) (time.Time, error) { return time.Parse(time.RFC3339, s) }

func gt(v interface{}, path string) (time.Time, error) {
	s, ok := gv(v, path).(string)
	if !ok {
		return time.Time{}, errMissing(path)
	}
	t, err := parseT(s)
	if err != nil {
		return time.Time{}, errMalformed(path)
	}
	return t, nil
}

type strErr string

func (e strErr) Error() string    { return string(e) }
func errMissing(p string) error   { return strErr(p + " is missing or not a string") }
func errMalformed(p string) error { return strErr(p + " is not an RFC 3339 date-time") }

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func fmtT(t time.Time) string { return t.UTC().Format(time.RFC3339) }
