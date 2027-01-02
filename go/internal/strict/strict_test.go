package strict

import (
	"strings"
	"testing"
)

func TestTaken(t *testing.T) {
	v, err := Object([]byte(` {"a":"x\u00e9\ud83d\ude00","b":[1,true,null],"c":{"d":2}} `))
	if err != nil {
		t.Fatal(err)
	}
	if v["a"] != "x\u00e9\U0001F600" {
		t.Fatalf("a = %q", v["a"])
	}
	if n, ok := Whole(v["c"].(map[string]any)["d"]); !ok || n != 2 {
		t.Fatalf("d = %v %v", n, ok)
	}
}

func TestRefused(t *testing.T) {
	for name, in := range map[string]string{
		"member twice":           `{"a":1,"a":2}`,
		"member twice by escape": `{"a":1,"\u0061":2}`,
		"member twice deep":      `{"x":[{"a":1,"a":2}]}`,
		"text behind":            `{"a":1} x`,
		"second object":          `{}{}`,
		"half surrogate":         `{"a":"\ud83d"}`,
		"half surrogate in name": `{"\ude00":1}`,
		"byte order mark":        "\xef\xbb\xbf{}",
		"not utf-8":              "{\"a\":\"\xff\"}",
		"control sign in a text": "{\"a\":\"\n\"}",
		"other white space":      "\u00a0{}",
		"65 levels":              strings.Repeat(`{"a":`, 65) + "1" + strings.Repeat("}", 65),
		"4,301 digits":           `{"a":` + strings.Repeat("1", 4301) + `}`,
		"zero in front":          `{"a":01}`,
		"no object":              `[1]`,
		"empty":                  ``,
		"comma at the end":       `{"a":1,}`,
		"NaN":                    `{"a":NaN}`,
	} {
		if _, err := Object([]byte(in)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if _, err := Object([]byte(strings.Repeat(`{"a":`, 63) + "{}" + strings.Repeat("}", 63))); err != nil {
		t.Errorf("64 levels: %v", err)
	}
}

func TestWhole(t *testing.T) {
	v, err := Object([]byte(`{"a":1.0,"b":1e3,"c":-0,"d":9007199254740991,"e":9007199254740992,"f":true}`))
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]bool{"a": false, "b": false, "c": false, "d": true, "e": false, "f": false} {
		if _, ok := Whole(v[k]); ok != want {
			t.Errorf("%s: %v", k, ok)
		}
	}
}

func TestCanonicalList(t *testing.T) {
	got := string(CanonicalList("a\"\\/<é>", "\b\t\n\f\r\x01\x7f"))
	want := "[\"a\\\"\\\\/<é>\",\"\\b\\t\\n\\f\\r\\u0001\x7f\"]"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}
