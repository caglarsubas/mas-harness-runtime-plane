// Package strict reads JSON the way the token contract asks for it: UTF-8, no
// member twice at any depth, no half surrogate, at most 64 levels.
package strict

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxLevels = 64
	maxDigits = 4300
	maxWhole  = 1<<53 - 1
)

// ErrForm is the one error of this package; it never holds a part of the input.
var ErrForm = errors.New("not strict JSON")

type reader struct {
	b []byte
	i int
}

// Object reads one JSON object. Numbers come back as json.Number.
func Object(b []byte) (map[string]any, error) {
	if !utf8.Valid(b) {
		return nil, ErrForm
	}
	r := &reader{b: b}
	r.space()
	if r.peek() != '{' {
		return nil, ErrForm
	}
	v, ok := r.value(0)
	if !ok {
		return nil, ErrForm
	}
	if r.space(); r.i != len(b) {
		return nil, ErrForm
	}
	return v.(map[string]any), nil
}

func (r *reader) peek() byte {
	if r.i < len(r.b) {
		return r.b[r.i]
	}
	return 0
}

func (r *reader) space() {
	for r.i < len(r.b) && strings.IndexByte(" \t\n\r", r.b[r.i]) >= 0 {
		r.i++
	}
}

func (r *reader) word(w string, v any) (any, bool) {
	if !strings.HasPrefix(string(r.b[r.i:min(len(r.b), r.i+len(w))]), w) {
		return nil, false
	}
	r.i += len(w)
	return v, true
}

func (r *reader) value(level int) (any, bool) {
	switch c := r.peek(); {
	case c == '{':
		return r.object(level + 1)
	case c == '[':
		return r.list(level + 1)
	case c == '"':
		return r.text()
	case c == 't':
		return r.word("true", true)
	case c == 'f':
		return r.word("false", false)
	case c == 'n':
		return r.word("null", nil)
	case c == '-' || c >= '0' && c <= '9':
		return r.number()
	}
	return nil, false
}

func (r *reader) object(level int) (any, bool) {
	if level > maxLevels {
		return nil, false
	}
	r.i++
	out := map[string]any{}
	if r.space(); r.peek() == '}' {
		r.i++
		return out, true
	}
	for {
		r.space()
		if r.peek() != '"' {
			return nil, false
		}
		k, ok := r.text()
		if !ok {
			return nil, false
		}
		if _, twice := out[k.(string)]; twice {
			return nil, false
		}
		if r.space(); r.peek() != ':' {
			return nil, false
		}
		r.i++
		r.space()
		v, ok := r.value(level)
		if !ok {
			return nil, false
		}
		out[k.(string)] = v
		r.space()
		switch r.peek() {
		case ',':
			r.i++
		case '}':
			r.i++
			return out, true
		default:
			return nil, false
		}
	}
}

func (r *reader) list(level int) (any, bool) {
	if level > maxLevels {
		return nil, false
	}
	r.i++
	out := []any{}
	if r.space(); r.peek() == ']' {
		r.i++
		return out, true
	}
	for {
		r.space()
		v, ok := r.value(level)
		if !ok {
			return nil, false
		}
		out = append(out, v)
		r.space()
		switch r.peek() {
		case ',':
			r.i++
		case ']':
			r.i++
			return out, true
		default:
			return nil, false
		}
	}
}

func (r *reader) hex4() (rune, bool) {
	if r.i+4 > len(r.b) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(r.b[r.i:r.i+4]), 16, 16)
	if err != nil {
		return 0, false
	}
	r.i += 4
	return rune(n), true
}

func (r *reader) text() (any, bool) {
	r.i++
	var out strings.Builder
	for r.i < len(r.b) {
		c := r.b[r.i]
		r.i++
		switch {
		case c == '"':
			return out.String(), true
		case c < 0x20:
			return nil, false
		case c != '\\':
			out.WriteByte(c)
			continue
		}
		e := r.peek()
		r.i++
		if k := strings.IndexByte(`"\/bfnrt`, e); k >= 0 && e != 0 {
			out.WriteByte("\"\\/\b\f\n\r\t"[k])
			continue
		}
		if e != 'u' {
			return nil, false
		}
		h, ok := r.hex4()
		if !ok {
			return nil, false
		}
		if utf16.IsSurrogate(h) {
			if r.i+2 > len(r.b) || r.b[r.i] != '\\' || r.b[r.i+1] != 'u' {
				return nil, false
			}
			r.i += 2
			low, ok := r.hex4()
			if !ok {
				return nil, false
			}
			if h = utf16.DecodeRune(h, low); h == utf8.RuneError {
				return nil, false
			}
		}
		out.WriteRune(h)
	}
	return nil, false
}

func (r *reader) number() (any, bool) {
	from, digits := r.i, 0
	run := func() int {
		n := 0
		for c := r.peek(); c >= '0' && c <= '9'; c = r.peek() {
			r.i++
			n++
		}
		digits += n
		return n
	}
	if r.peek() == '-' {
		r.i++
	}
	zero := r.peek() == '0'
	if n := run(); n == 0 || zero && n > 1 {
		return nil, false
	}
	if r.peek() == '.' {
		r.i++
		if run() == 0 {
			return nil, false
		}
	}
	if c := r.peek(); c == 'e' || c == 'E' {
		r.i++
		if c := r.peek(); c == '+' || c == '-' {
			r.i++
		}
		if run() == 0 {
			return nil, false
		}
	}
	if digits > maxDigits {
		return nil, false
	}
	return json.Number(r.b[from:r.i]), true
}

// Whole gives a whole number from 0 to 2^53-1, written without point or exponent.
func Whole(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok || strings.ContainsAny(string(n), "-.eE") {
		return 0, false
	}
	x, err := strconv.ParseInt(string(n), 10, 64)
	return x, err == nil && x <= maxWhole
}

// CanonicalList is the RFC 8785 text of a list of texts.
func CanonicalList(parts ...string) []byte {
	out := []byte{'['}
	for i, p := range parts {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, '"')
		for _, c := range []byte(p) {
			k := strings.IndexByte("\"\\\b\t\n\f\r", c)
			switch {
			case k >= 0:
				out = append(out, '\\', "\"\\btnfr"[k])
			case c < 0x20:
				out = append(out, `\u00`...)
				out = append(out, "0123456789abcdef"[c>>4], "0123456789abcdef"[c&15])
			default:
				out = append(out, c)
			}
		}
		out = append(out, '"')
	}
	return append(out, ']')
}
