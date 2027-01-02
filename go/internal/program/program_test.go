package program

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type sample struct {
	Listen string `json:"listen"`
	Number int    `json:"number"`
	Extra  string `json:"extra" optional:"yes"`
}

func TestSettings(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		good bool
	}{
		"good":           {`{"listen":"127.0.0.1:0","number":2}`, true},
		"with the extra": {`{"listen":"127.0.0.1:0","number":2,"extra":"x"}`, true},
		"extra is null":  {`{"listen":"127.0.0.1:0","number":2,"extra":null}`, false},
		"a null":         {`{"listen":null,"number":2}`, false},
		"unknown member": {`{"listen":"127.0.0.1:0","number":2,"x":1}`, false},
		"other letters":  {`{"Listen":"127.0.0.1:0","number":2}`, false},
		"missing":        {`{"listen":"127.0.0.1:0"}`, false},
		"twice":          {`{"listen":"a","listen":"b","number":2}`, false},
		"another kind":   {`{"listen":"a","number":"2"}`, false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		var s sample
		if err := Settings(dir, &s); (err == nil) != c.good {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOnlyThisMachine(t *testing.T) {
	for a, good := range map[string]bool{"127.0.0.1:8462": true, "0.0.0.0:8462": false, ":8462": false, "localhost:8462": false, "[::1]:8462": false, "10.0.0.1:1": false} {
		if (Local(a) == nil) != good {
			t.Errorf("listen %s", a)
		}
	}
	if err := ServePlain("0.0.0.0:0", http.NotFoundHandler()); err == nil {
		t.Error("a program listened to everybody")
	}
}

func TestSecret(t *testing.T) {
	f := filepath.Join(t.TempDir(), "s")
	for text, good := range map[string]bool{strings.Repeat("a", 16): true, strings.Repeat("a", 16) + "\n": true, "short": false, "": false, "a b c d e f g h i j k": false} {
		_ = os.WriteFile(f, []byte(text), 0o600)
		got, err := Secret(f)()
		if (err == nil) != good || strings.HasSuffix(got, "\n") {
			t.Errorf("%q: %q %v", text, got, err)
		}
	}
	for n, good := range map[int]bool{0: false, 31: false, 32: true, 512: true, 513: false} {
		_ = os.WriteFile(f, []byte(strings.Repeat("a", n)+"\n"), 0o600)
		if got, err := Token(f)(); (err == nil) != good || good && len(got) != n {
			t.Errorf("a token of %d: %d signs, %v", n, len(got), err)
		}
	}
	_ = os.WriteFile(f, []byte(strings.Repeat("a", 32)+"é"), 0o600)
	if _, err := Token(f)(); err == nil {
		t.Error("a token with a sign that is not visible ASCII")
	}
	for mode, good := range modes {
		if err := os.WriteFile(f, []byte(strings.Repeat("a", 16)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Secret(f)(); (err == nil) != good {
			t.Errorf("mode %o: %v", mode, err)
		}
		_ = os.Chmod(f, 0o600)
	}
	if _, err := Secret(filepath.Dir(f))(); err == nil {
		t.Error("a folder")
	}
}
