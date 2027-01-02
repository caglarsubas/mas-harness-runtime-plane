package record

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type words struct {
	mu   sync.Mutex
	said bytes.Buffer
}

func (w *words) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.said.Write(b)
}
func (w *words) String() string { w.mu.Lock(); defer w.mu.Unlock(); return w.said.String() }

func soon(what func() bool) bool {
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if what() {
			return true
		}
	}
	return false
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// begin opens a record with a quick second try and with other ways to the disk.
func begin(t *testing.T, path string, change func(*Record)) (*Record, *words) {
	t.Helper()
	said := &words{}
	r := &Record{path: path, log: slog.New(slog.NewTextHandler(said, nil)), again: 5 * time.Millisecond, write: (*os.File).Write, sync: (*os.File).Sync}
	if change != nil {
		change(r)
	}
	if err := r.open(); err != nil {
		t.Fatal(err)
	}
	r.start()
	t.Cleanup(r.Close)
	return r, said
}

func at(name string) Entry { return Entry{Kind: Taken, SessionID: name} }

func TestWhichFileIsTaken(t *testing.T) {
	put := func(mode os.FileMode) func(string) error {
		return func(p string) error {
			if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
				return err
			}
			return os.Chmod(p, mode)
		}
	}
	for name, c := range map[string]struct {
		make func(path string) error
		good bool
	}{
		"none yet":       {func(string) error { return nil }, true},
		"its own":        {put(0o600), true},
		"its group's":    {put(0o640), false},
		"group writes":   {put(0o660), false},
		"everybody's":    {put(0o604), false},
		"a folder":       {func(p string) error { return os.Mkdir(p, 0o700) }, false},
		"a pipe":         {func(p string) error { return syscall.Mkfifo(p, 0o600) }, false},
		"a link":         {func(p string) error { _ = put(0o600)(p + ".real"); return os.Symlink(p+".real", p) }, false},
		"a link to none": {func(p string) error { return os.Symlink(p+".none", p) }, false},
	} {
		path := filepath.Join(t.TempDir(), "questions")
		if err := c.make(path); err != nil {
			t.Fatal(err)
		}
		r, err := Open(path, slog.New(slog.DiscardHandler))
		if (err == nil) != c.good {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil {
			continue
		}
		if st, err := os.Lstat(path); err != nil || st.Mode() != 0o600 || !r.Writable() {
			t.Errorf("%s: %v %v", name, st.Mode(), err)
		}
		r.Close()
	}
	dir := t.TempDir()
	t.Chdir(dir)
	for _, path := range []string{"", "questions", "./questions", filepath.Join(dir, "none", "questions")} {
		if r, err := Open(path, slog.New(slog.DiscardHandler)); err == nil {
			r.Close()
			t.Errorf("%q was taken", path)
		}
	}
}

func TestTheFormOfALine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "questions")
	r, _ := begin(t, path, nil)
	task, outcome := "task.1", "ANSWERED"
	full := Entry{Kind: Ended, Time: "2026-12-31T06:00:00.000Z", OrganizationID: "tenant.a", PersonID: "person.1", SessionID: "session.1", TaskID: &task,
		Outcome: &outcome, Sources: []Source{{"s", "v", Place{7, 9}}}, CorrelationID: "c"}
	if r.Write(full, full) != nil || r.Write(Entry{Kind: Refused}, Entry{}) != nil {
		t.Fatal("not written")
	}
	want := `{"recordVersion":1,"kind":"ENDED","time":"2026-12-31T06:00:00.000Z","organizationId":"tenant.a","personId":"person.1","sessionId":"session.1",` +
		`"taskId":"task.1","outcome":"ANSWERED","reasonCode":null,"sources":[{"sourceId":"s","documentVersion":"v","passage":{"start":7,"end":9}}],"correlationId":"c"}` + "\n" +
		`{"recordVersion":1,"kind":"REFUSED","time":"","organizationId":"","personId":"","sessionId":"","taskId":null,"outcome":null,"reasonCode":null,"sources":[],"correlationId":""}` + "\n"
	if got := read(t, path); got != want {
		t.Errorf("%s", got)
	}
}

// What stands in the file stays as it is. A line without an end gets one.
func TestTheNextStartGoesOn(t *testing.T) {
	for before, begun := range map[string]string{"": "", "{}\n": "{}\n", "{}\n{\"kind\":\"TAK": "{}\n{\"kind\":\"TAK\n", "{}": "{}\n"} {
		path := filepath.Join(t.TempDir(), "questions")
		if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
		r, _ := begin(t, path, nil)
		if got := read(t, path); got != begun || !r.Writable() {
			t.Errorf("%q became %q", before, got)
		}
		if err := r.Write(at("a"), at("b")); err != nil || read(t, path) != begun+string(at("a").line()) {
			t.Errorf("%q: %v, then %q", before, err, read(t, path))
		}
	}
	// The disk is full when the program starts: it runs, but it isn't ready.
	path := filepath.Join(t.TempDir(), "questions")
	_ = os.WriteFile(path, []byte("{"), 0o600)
	var full sync.Mutex
	isFull := true
	r, _ := begin(t, path, func(r *Record) {
		r.write = func(f *os.File, b []byte) (int, error) {
			full.Lock()
			defer full.Unlock()
			if isFull {
				return 0, syscall.ENOSPC
			}
			return f.Write(b)
		}
	})
	if r.Writable() {
		t.Error("writable on a full disk")
	}
	full.Lock()
	isFull = false
	full.Unlock()
	if !soon(r.Writable) || read(t, path) != "{\n" {
		t.Errorf("after it: %q", read(t, path))
	}
}

func TestALineCountsWhenItIsOnTheDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "questions")
	stands, goOn := make(chan bool, 100), make(chan bool)
	syncs := 0
	r, _ := begin(t, path, func(r *Record) {
		r.sync = func(f *os.File) error { syncs++; stands <- true; <-goOn; return f.Sync() }
	})
	first := make(chan error, 1)
	go func() { first <- r.Write(at("first"), at("late")) }()
	select {
	case <-stands:
	case <-time.After(3 * time.Second):
		t.Fatal("nobody waits for the disk")
	}
	select {
	case <-first:
		t.Error("it came back before the disk had the line")
	case <-time.After(30 * time.Millisecond):
	}
	if !r.Writable() {
		t.Error("a write that has just begun")
	}
	r.mu.Lock()
	r.begun = time.Now().Add(-slow)
	r.mu.Unlock()
	if r.Writable() {
		t.Error("a write that has stood for five seconds")
	}
	// All that come meanwhile go to the disk together.
	rest := make(chan error, 50)
	for i := range 50 {
		go func() { rest <- r.Write(at(fmt.Sprint("n", i)), at("late")) }()
	}
	if !soon(func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.next != nil && len(r.next.lines) == 50 }) {
		t.Fatal("they don't wait")
	}
	close(goOn)
	if err := <-first; err != nil {
		t.Error(err)
	}
	for range 50 {
		if err := <-rest; err != nil {
			t.Error(err)
		}
	}
	r.Close()
	if got := read(t, path); syncs != 2 || strings.Count(got, "\n") != 51 || !strings.HasPrefix(got, string(at("first").line())) {
		t.Errorf("%d ways to the disk for %d lines", syncs, strings.Count(got, "\n"))
	}
}

func TestALineThatCannotBeWritten(t *testing.T) {
	broken := errors.New("MARKED /a/path")
	for name, change := range map[string]func(r *Record, bad func() bool){
		"the write": func(r *Record, bad func() bool) {
			r.write = func(f *os.File, b []byte) (int, error) {
				if bad() {
					n, _ := f.Write(b[:min(len(b), 10)]) // a part gets there
					return n, broken
				}
				return f.Write(b)
			}
		},
		"a short write": func(r *Record, bad func() bool) {
			r.write = func(f *os.File, b []byte) (int, error) {
				if bad() {
					return f.Write(b[:min(len(b), 10)])
				}
				return f.Write(b)
			}
		},
		"the disk": func(r *Record, bad func() bool) {
			r.sync = func(f *os.File) error {
				if bad() {
					return broken
				}
				return f.Sync()
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "questions")
			var mu sync.Mutex
			isBad := false
			set := func(b bool) { mu.Lock(); isBad = b; mu.Unlock() }
			r, said := begin(t, path, func(r *Record) { change(r, func() bool { mu.Lock(); defer mu.Unlock(); return isBad }) })
			if err := r.Write(at("one"), at("late-one")); err != nil {
				t.Fatal(err)
			}
			set(true)
			if err := r.Write(at("two"), at("late-two")); err != ErrNotWritten || r.Writable() {
				t.Errorf("%v, writable %t", err, r.Writable())
			}
			if err := r.Write(at("three"), at("late-three")); err != ErrNotWritten {
				t.Error(err)
			}
			set(false)
			if !soon(r.Writable) {
				t.Fatal("it doesn't come back by itself")
			}
			if err := r.Write(at("four"), at("late-four")); err != nil {
				t.Error(err)
			}
			got := read(t, path)
			if !strings.HasPrefix(got, string(at("one").line())) || !strings.HasSuffix(got, "\n"+string(at("late-two").line())+string(at("late-three").line())+string(at("four").line())) {
				t.Errorf("%s", got)
			}
			if s := said.String(); strings.Contains(s, "MARKED") || strings.Count(s, "not writable") != 1 || strings.Count(s, "is writable") != 2 {
				t.Errorf("the log: %s", s)
			}
		})
	}
}

// The write went through and the disk said no: both lines stand, and the last one counts.
func TestALineThatTheDiskDidNotConfirm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "questions")
	syncs := 0
	r, _ := begin(t, path, func(r *Record) {
		r.sync = func(f *os.File) error {
			if syncs++; syncs == 1 {
				return syscall.EIO
			}
			return f.Sync()
		}
	})
	task, answered, why := "task.1", "ANSWERED", NotWritable
	full := Entry{Kind: Ended, TaskID: &task, Outcome: &answered, Sources: []Source{{"s", "v", Place{7, 9}}}}
	late := Entry{Kind: Ended, TaskID: &task, Outcome: &answered, ReasonCode: &why}
	if err := r.Write(full, late); err != ErrNotWritten {
		t.Errorf("it counts: %v", err)
	}
	if !soon(r.Writable) {
		t.Fatal("it doesn't come back")
	}
	if got := read(t, path); got != string(full.line())+string(late.line()) {
		t.Errorf("%s", got)
	}
}

func TestTheFileDoesNotGrowWhileTheDiskSaysNo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "questions")
	var mu sync.Mutex
	syncs, bad := 0, true
	r, _ := begin(t, path, func(r *Record) {
		r.sync = func(f *os.File) error {
			mu.Lock()
			defer mu.Unlock()
			if syncs++; bad {
				return syscall.EIO
			}
			return f.Sync()
		}
	})
	if err := r.Write(at("one"), at("late-one")); err != ErrNotWritten {
		t.Error(err)
	}
	if err := r.Write(at("two"), at("late-two")); err != ErrNotWritten {
		t.Error(err)
	}
	if !soon(func() bool { mu.Lock(); defer mu.Unlock(); return syncs >= 6 }) {
		t.Fatal("nobody tries again")
	}
	if got := read(t, path); got != string(at("one").line()) {
		t.Errorf("while the disk says no:\n%s", got)
	}
	mu.Lock()
	bad = false
	mu.Unlock()
	if !soon(r.Writable) {
		t.Fatal("it doesn't come back")
	}
	if got := read(t, path); got != string(at("one").line())+string(at("late-one").line())+string(at("late-two").line()) {
		t.Errorf("after it:\n%s", got)
	}
}

func TestAnotherFileInItsPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "questions")
	r, _ := begin(t, path, nil)
	if err := r.Write(at("one"), at("late")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := r.Write(at("two"), at("late")); err != nil || read(t, path) != string(at("two").line()) || read(t, path+".old") != string(at("one").line()) {
		t.Errorf("%v %q", err, read(t, path))
	}
	// Somebody has put another good file there already.
	if err := os.WriteFile(path+".new", []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	if err := r.Write(at("three"), at("late")); err != nil || read(t, path) != "{}\n"+string(at("three").line()) {
		t.Errorf("%v %q", err, read(t, path))
	}
	for name, spoil := range map[string]func() error{
		"open to others": func() error { return os.Chmod(path, 0o644) },
		"a link":         func() error { _ = os.Remove(path); return os.Symlink(path+".old", path) },
		"a folder":       func() error { _ = os.Remove(path); return os.Mkdir(path, 0o700) },
	} {
		if err := spoil(); err != nil {
			t.Fatal(err)
		}
		if err := r.Write(at("three"), at("late")); err == nil {
			t.Errorf("%s: written", name)
		}
		_ = os.Remove(path)
		if !soon(r.Writable) {
			t.Errorf("%s: it doesn't come back", name)
		}
	}
	if read(t, path+".old") != string(at("one").line()) {
		t.Error("something was written through the link")
	}
}

func TestWhatIsOwedHasABound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "questions")
	r, said := begin(t, path, func(r *Record) {
		r.write = func(*os.File, []byte) (int, error) { return 0, io.ErrShortWrite }
	})
	var all sync.WaitGroup
	for range maxOwed + 3 {
		all.Go(func() {
			if r.Write(at("MARKED"), at("MARKED")) == nil {
				t.Error("written")
			}
		})
	}
	all.Wait()
	r.Close()
	if n := len(r.owed); n != maxOwed || r.lost != 3 {
		t.Errorf("%d owed, %d lost", n, r.lost)
	}
	if s := said.String(); !strings.Contains(s, fmt.Sprintf("lines of the record are lost\" count=%d\n", maxOwed+3)) || strings.Contains(s, "MARKED") {
		t.Errorf("the log: %s", s)
	}
	if r.Write(at("x"), at("x")) == nil || r.Writable() {
		t.Error("a line after the end")
	}
	if read(t, path) != "" {
		t.Error("something was written")
	}
}
