// Package record is the installation's own record of each question: one file,
// one JSON object a line, only ever added to. A line counts when it is on the
// disk. It never holds a question, an answer, a passage, a token or a name.
package record

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// The three kinds of line.
const (
	Taken   = "TAKEN"   // the task service has taken the question
	Ended   = "ENDED"   // its one end
	Refused = "REFUSED" // a no before a task was made
)

// NotWritable is the closed word for a record that takes no line.
const NotWritable = "RECORD_NOT_WRITABLE"

// ErrNotWritten: the line is not on the disk.
var ErrNotWritten = errors.New("the record's line is not written")

const (
	slow    = 5 * time.Second // a write that stands for longer means: not writable
	maxOwed = 4096            // lines that wait in memory for the disk; more are lost
)

// Entry is one line, with exactly these members.
type Entry struct {
	RecordVersion  int      `json:"recordVersion"`
	Kind           string   `json:"kind"`
	Time           string   `json:"time"`
	OrganizationID string   `json:"organizationId"`
	PersonID       string   `json:"personId"` // the short id, never the sign-in service's own
	SessionID      string   `json:"sessionId"`
	TaskID         *string  `json:"taskId"`
	Outcome        *string  `json:"outcome"`
	ReasonCode     *string  `json:"reasonCode"`
	Sources        []Source `json:"sources"`
	CorrelationID  string   `json:"correlationId"`
}

// Source names a passage by its place. Its digest stays out: whoever has the
// document could learn from it nothing new, but whoever has not could compare.
type Source struct {
	SourceID        string `json:"sourceId"`
	DocumentVersion string `json:"documentVersion"`
	Passage         Place  `json:"passage"`
}

// Place is counted in bytes; the end is not part of it.
type Place struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
}

func (e Entry) line() []byte {
	e.RecordVersion = 1
	if e.Sources == nil {
		e.Sources = []Source{}
	}
	b, _ := json.Marshal(e)
	return append(b, '\n')
}

// Record is the open file. One goroutine alone writes; lines that come at the
// same time share one way to the disk.
type Record struct {
	path  string
	log   *slog.Logger
	again time.Duration // how often a broken record is tried
	write func(*os.File, []byte) (int, error)
	sync  func(*os.File) error

	mu     sync.Mutex
	next   *batch
	broken bool
	begun  time.Time // of the write that stands now; zero: none
	closed bool

	kick, stop, ended chan struct{}

	// For the writing goroutine alone.
	file   *os.File
	owed   [][]byte // lines that could not be written, in order
	lost   int      // of them, those that found no place
	told   string   // the last word in the log
	unsure bool     // the last flush failed
}

type batch struct {
	lines, late [][]byte
	done        chan struct{}
	err         error
}

// Open makes the file or goes on with it. An error is a wrong setting. If the
// file can be opened but not written, the record is there and not Writable.
func Open(path string, log *slog.Logger) (*Record, error) {
	r := &Record{path: path, log: log, again: 2 * time.Second, write: (*os.File).Write, sync: (*os.File).Sync}
	if err := r.open(); err != nil {
		return nil, err
	}
	r.start()
	return r, nil
}

func (r *Record) open() (err error) {
	if !filepath.IsAbs(r.path) {
		return errors.New("recordFile is not a whole path")
	}
	r.file, err = openFile(r.path)
	return err
}

func (r *Record) start() {
	r.kick, r.stop, r.ended = make(chan struct{}, 1), make(chan struct{}), make(chan struct{})
	r.told = "nothing yet"
	r.broken = true // until the first round has gone well: it ends a line that was cut off
	r.round()
	go r.run()
}

// openFile follows no link and takes a plain file of its owner alone.
func openFile(path string) (*os.File, error) {
	bad := errors.New("the record's file can't be opened")
	// Without NONBLOCK a pipe in its place would hold up the start.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, bad
	}
	if st, err := f.Stat(); err != nil || !fits(st) {
		f.Close()
		return nil, errors.New("the record's file is no plain file, or open to others")
	}
	// A new file has to stand in its folder after a power cut too.
	folder, err := os.Open(filepath.Dir(path))
	if err == nil {
		err = folder.Sync()
		folder.Close()
	}
	if err != nil {
		f.Close()
		return nil, bad
	}
	return f, nil
}

func fits(st os.FileInfo) bool { return st.Mode().IsRegular() && st.Mode().Perm()&0o077 == 0 }

// Write returns when the entry is on the disk, or with an error when it is not.
// Then late is owed instead: it says what became of the question without the
// line, and it is written as soon as that is possible.
func (r *Record) Write(entry, late Entry) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return ErrNotWritten
	}
	if r.next == nil {
		r.next = &batch{done: make(chan struct{})}
	}
	b := r.next
	b.lines, b.late = append(b.lines, entry.line()), append(b.late, late.line())
	r.mu.Unlock()
	select {
	case r.kick <- struct{}{}:
	default: // a round is due already
	}
	<-b.done
	return b.err
}

// Writable says whether the last line got to the disk, and nothing is owed.
func (r *Record) Writable() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.broken && !r.closed && (r.begun.IsZero() || time.Since(r.begun) < slow)
}

// Close writes what is still there. Later lines are refused, and what is owed
// after the last try is lost: the log says how many.
func (r *Record) Close() {
	r.mu.Lock()
	first := !r.closed
	r.closed = true
	r.mu.Unlock()
	if first {
		close(r.stop)
	}
	<-r.ended
}

func (r *Record) run() {
	defer close(r.ended)
	tick := time.NewTicker(r.again)
	defer tick.Stop()
	for {
		select {
		case <-r.kick:
			r.round()
		case <-tick.C:
			r.round()
		case <-r.stop:
			r.round()
			if n := len(r.owed) + r.lost; n > 0 {
				r.log.Error("lines of the record are lost", "count", n)
			}
			if r.file != nil {
				r.file.Close()
			}
			return
		}
	}
}

// round takes all that waits to the disk at once.
func (r *Record) round() {
	r.mu.Lock()
	b, was := r.next, r.broken
	r.next = nil
	if b == nil && !was {
		r.mu.Unlock()
		return
	}
	r.begun = time.Now()
	r.mu.Unlock()
	lines := r.owed
	if b != nil {
		lines = append(lines[:len(lines):len(lines)], b.lines...)
	}
	why := r.put(bytes.Join(lines, nil))
	if why == "" {
		r.owed = nil
	} else if b != nil {
		free := min(maxOwed-len(r.owed), len(b.late))
		r.owed, r.lost = append(r.owed, b.late[:free]...), r.lost+len(b.late)-free
	}
	r.mu.Lock()
	r.broken, r.begun = why != "", time.Time{}
	r.mu.Unlock()
	if b != nil {
		if why != "" {
			b.err = ErrNotWritten
		}
		close(b.done)
	}
	if why != r.told {
		if r.told = why; why == "" {
			r.log.Info("the record is writable")
		} else {
			r.log.Error("the record is not writable", "reason", why)
		}
	}
}

// put adds lines to the file and waits for the disk. It gives a closed word if that fails.
func (r *Record) put(lines []byte) string {
	st, err := os.Lstat(r.path)
	if err == nil && !fits(st) {
		return "RECORD_FILE_REFUSED"
	}
	if r.file != nil { // the file in its place has to be the one that is open
		if held, herr := r.file.Stat(); err != nil || herr != nil || !os.SameFile(st, held) {
			r.file.Close()
			r.file = nil
		}
	}
	if r.file == nil {
		if r.file, err = openFile(r.path); err != nil {
			r.file = nil
			return "RECORD_NOT_OPENED"
		}
		r.log.Warn("the record's file was opened anew")
	}
	if st, err = r.file.Stat(); err != nil {
		return "RECORD_NOT_READ"
	}
	if st.Size() > 0 { // a line that was cut off gets its end, and stays
		last := make([]byte, 1)
		if _, err := r.file.ReadAt(last, st.Size()-1); err != nil {
			return "RECORD_NOT_READ"
		}
		if last[0] != '\n' {
			lines = append([]byte{'\n'}, lines...)
		}
	}
	if r.unsure { // else each try would add the owed lines once more
		if r.sync(r.file) != nil {
			return "RECORD_NOT_ON_DISK"
		}
		r.unsure = false
	}
	if len(lines) == 0 {
		return ""
	}
	if n, err := r.write(r.file, lines); err != nil || n != len(lines) {
		return "RECORD_NOT_WRITTEN"
	}
	if r.unsure = r.sync(r.file) != nil; r.unsure {
		return "RECORD_NOT_ON_DISK"
	}
	return ""
}
