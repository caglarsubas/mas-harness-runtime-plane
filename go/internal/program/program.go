// Package program is what the programs of this plane share: strict settings,
// secrets from files, TLS for the calls that come in and go out, health on a
// port of its own, and a server that stops in order.
package program

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"planeon/runtime/internal/strict"
)

// SettingsRefused is the program's end code when a setting is wrong.
const SettingsRefused = 64

// Settings reads settings.json in folder into a struct: each member there, none
// more. A field with the tag optional may be left out and then keeps its value.
func Settings(folder string, into any) error {
	bad := errors.New("settings.json refused")
	b, err := os.ReadFile(filepath.Join(folder, "settings.json"))
	if err != nil {
		return errors.New("settings.json can't be read")
	}
	m, err := strict.Object(b)
	if err != nil {
		return bad
	}
	t, known := reflect.TypeOf(into).Elem(), 0
	for i := range t.NumField() {
		name := t.Field(i).Tag.Get("json")
		v, there := m[name]
		switch {
		case there && v != nil:
			known++
		case there || t.Field(i).Tag.Get("optional") == "":
			return errors.New("settings.json has no " + name)
		}
	}
	if len(m) != known {
		return errors.New("settings.json has a member that is not known")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(into) != nil {
		return bad
	}
	return nil
}

// File finds a file that settings.json names: from its own folder on, unless the whole path is given.
func File(folder, name string) string {
	if name == "" || filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(folder, name)
}

// Local refuses every address to listen on but this machine's own.
func Local(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" || port == "" {
		return errors.New("only 127.0.0.1 and a port is served")
	}
	return nil
}

// Closed reads a file with a secret or a key: its owner may write it, its group
// may read it, and nobody else may do anything with it.
func Closed(path string) ([]byte, error) {
	bad := errors.New("the file of a secret or a key can't be read")
	f, err := os.Open(path)
	if err != nil {
		return nil, bad
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, bad
	} else if st.Mode().Perm()&0o037 != 0 {
		return nil, errors.New("the file of a secret or a key is open to others")
	}
	b, err := io.ReadAll(io.LimitReader(f, 65536))
	if err != nil {
		return nil, bad
	}
	return b, nil
}

// Token gives a reader of the file of a token between our own services: 32 to
// 512 visible signs. The file is read anew each time.
func Token(path string) func() (string, error) { return secret(path, 32, 512) }

// Secret is the same for the secret that the customer's sign-in service gave
// out: how long that one is, is not ours to say.
func Secret(path string) func() (string, error) { return secret(path, 16, 1024) }

func secret(path string, least, most int) func() (string, error) {
	return func() (string, error) {
		b, err := Closed(path)
		if err != nil {
			return "", err
		}
		s := strings.TrimSuffix(string(b), "\n")
		if len(s) < least || len(s) > most || strings.IndexFunc(s, func(c rune) bool { return c < 33 || c > 126 }) >= 0 {
			return "", errors.New("a secret has a wrong form")
		}
		return s, nil
	}
}

// Stopped ends with SIGTERM or SIGINT.
func Stopped() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
}

func server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10}
}

// errorLog takes net/http's own lines. They name the caller's address and have
// no bound, so a closed word and a count stand for them, at most once in a while.
type errorLog struct {
	log   *slog.Logger
	every time.Duration
	mu    sync.Mutex
	count map[string]int
}

func (e *errorLog) logger() *log.Logger { return log.New(e, "", 0) }

func (e *errorLog) Write(line []byte) (int, error) {
	word := "OTHER"
	for begin, w := range map[string]string{"http: TLS handshake error": "HANDSHAKE_FAILED", "http: Accept error": "ACCEPT_FAILED", "http: panic": "CALL_BROKE_OFF"} {
		if bytes.HasPrefix(line, []byte(begin)) {
			word = w
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.count) == 0 {
		e.count = map[string]int{}
		time.AfterFunc(e.every, e.tell)
	}
	e.count[word]++
	return len(line), nil
}

// tell writes what was counted, if anything.
func (e *errorLog) tell() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for word, n := range e.count {
		e.log.Warn("connections failed", "reason", word, "count", n)
	}
	e.count = nil
}

// ServePlain is for test-signin alone, which never leaves this machine: one
// port, no TLS. It answers until SIGTERM or SIGINT, then lets calls end.
func ServePlain(address string, h http.Handler) error {
	if err := Local(address); err != nil {
		return err
	}
	l, err := net.Listen("tcp4", address)
	if err != nil {
		return err
	}
	s := server(h)
	ctx, done := Stopped()
	defer done()
	failed := make(chan error, 1)
	go func() { failed <- s.Serve(l) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return s.Shutdown(end)
}
