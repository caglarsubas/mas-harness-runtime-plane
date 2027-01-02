package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"planeon/runtime/internal/record"
)

// lines reads the record as somebody with the file in their hand would.
func (r *rig) lines() []m {
	r.t.Helper()
	b, err := os.ReadFile(r.recordFile)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []m
	for _, l := range strings.SplitAfter(string(b), "\n") {
		if l == "" {
			continue
		}
		var x m
		if json.Unmarshal([]byte(l), &x) != nil || !strings.HasSuffix(l, "\n") {
			r.t.Fatalf("no line of its own: %q", l)
		}
		out = append(out, x)
	}
	return out
}

func short(x m) string {
	return fmt.Sprintf("%v %v %v %v %d", x["kind"], x["taskId"], x["outcome"], x["reasonCode"], len(x["sources"].([]any)))
}

// spoil makes the record refuse its own file, and mend undoes it.
func (r *rig) spoil() { r.mode(0o644) }
func (r *rig) mend()  { r.mode(0o600) }
func (r *rig) mode(mode os.FileMode) {
	if err := os.Chmod(r.recordFile, mode); err != nil {
		r.t.Error(err)
	}
}

func (r *rig) writable() bool {
	for end := time.Now().Add(6 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if r.gateway().c.Record.Writable() {
			return true
		}
	}
	return false
}

func TestTheLinesOfAnAnsweredQuestion(t *testing.T) {
	r := newRig(t, nil)
	at, tok := r.answeredTask("person-ada")
	person, _ := r.reg.Check(tok, ownName, time.Now())
	got := r.lines()
	if len(got) != 2 || short(got[0]) != "TAKEN task.1 <nil> <nil> 0" || short(got[1]) != "ENDED task.1 ANSWERED <nil> 1" {
		t.Fatalf("%v", got)
	}
	for _, x := range got {
		if len(x) != 11 || x["recordVersion"] != float64(1) || x["organizationId"] != "tenant.a" || x["personId"] != person.ShortID() ||
			x["sessionId"] != strings.Split(at, "/")[4] || x["correlationId"] != got[0]["correlationId"] || !uuidForm.MatchString(fmt.Sprint(x["correlationId"])) {
			t.Errorf("%v", x)
		}
		when, err := time.Parse(time.RFC3339, fmt.Sprint(x["time"]))
		if err != nil || !regexp.MustCompile(`\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z\z`).MatchString(fmt.Sprint(x["time"])) || time.Since(when) > 5*time.Second || time.Until(when) > 0 {
			t.Errorf("time %v", x["time"])
		}
	}
	want := m{"sourceId": "00000001-0001-4000-8000-000000000000", "documentVersion": "sha256:" + strings.Repeat("b", 64), "passage": m{"start": 7, "end": 7 + len(passage)}}
	a, _ := json.Marshal(want)
	if b, _ := json.Marshal(got[1]["sources"].([]any)[0]); string(a) != string(b) {
		t.Errorf("source %s", b)
	}
	all, _ := os.ReadFile(r.recordFile)
	for _, never := range []string{"MARKED", "person-ada", "Ada", tok, "127.0.0.1", "passageDigest", "question-key"} {
		if strings.Contains(string(all), never) {
			t.Errorf("the record holds %s", never)
		}
	}
	// The same key again: the question was taken once.
	r.call("POST", strings.TrimSuffix(at, "/task.1/passages"), tok, "question-key-0001", ask(question))
	if n := len(r.lines()); n != 2 {
		t.Errorf("%d lines after the same key", n)
	}
}

func TestEachEndHasItsLine(t *testing.T) {
	ending := func(word, reason string, retry bool) func(string) m {
		return func(id string) m {
			e := m{"word": word, "operationId": "0a1b2c3d-0001-4000-8000-000000000000", "retryable": retry}
			if reason != "" {
				e["reason"] = reason
			}
			return m{"taskId": id, "state": "TASK_STATE_COMPLETED", "ending": e}
		}
	}
	for want, snapshot := range map[string]func(string) m{
		"NOT_ANSWERED NO_MATCH 0":        ending("NOT_ANSWERED", "NO_MATCH", false),
		"WITHHELD_AT_LAST_CHECK <nil> 0": ending("WITHHELD_AT_LAST_CHECK", "", true),
		"ANSWERED TEXT_EXPIRED 0":        func(id string) m { return answered(id, 29_500, 30) },
		"FAILED <nil> 0":                 inState("TASK_STATE_FAILED"),
		"CANCELED <nil> 0":               inState("TASK_STATE_CANCELED"),
		"REJECTED <nil> 0":               inState("TASK_STATE_REJECTED"),
		"COMPLETED <nil> 0":              inState("TASK_STATE_COMPLETED"),
	} {
		t.Run(want, func(t *testing.T) {
			r := newRig(t, nil)
			r.snapshot = snapshot
			tok := r.signIn("person-ada")
			r.allow(tok, true)
			id := r.open(tok)
			r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question))
			s := r.session(id)
			if !soon(func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.state == "IDLE" }) {
				t.Fatal("no end")
			}
			if got := r.lines(); len(got) != 2 || short(got[1]) != "ENDED task.1 "+want {
				t.Errorf("%v", got)
			}
		})
	}
}

func TestEachRefusalHasItsLine(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = inState("TASK_STATE_FAILED")
	tok := r.signIn("person-ada")
	n := 0
	try := func(name, path, tok, key, text string, status int, line string) {
		t.Helper()
		st, out, raw := r.call("POST", path, tok, key, text)
		got := r.lines()
		if st != status {
			t.Errorf("%s: %d %s", name, st, raw)
		}
		if line == "" && len(got) != n || line != "" && len(got) != n+1 {
			t.Fatalf("%s: %d lines, %d before", name, len(got), n)
		}
		if n = len(got); line != "" && (short(got[n-1]) != line || got[n-1]["correlationId"] != out["correlationId"]) {
			t.Errorf("%s: %s", name, short(got[n-1]))
		}
	}
	_, id, _ := r.openWith(tok, "open-session-key-1")
	path := sessions + "/" + id + "/tasks"
	try("no notice yet", path, tok, "question-key-0001", ask("x"), 409, "REFUSED <nil> REFUSED NOTICE_NOT_DELIVERED 0")
	r.read(id, tok, "", "notice.delivered")
	try("no right", path, tok, "question-key-0001", ask("x"), 403, "REFUSED <nil> REFUSED FORBIDDEN 0")
	try("nobody", path, "", "question-key-0001", ask("x"), 401, "")
	try("no question", path, tok, "question-key-0001", ask(""), 400, "")
	try("no such session", sessions+"/session.1/tasks", tok, "question-key-0001", ask("x"), 404, "")
	r.allow(tok, true)
	r.mu.Lock()
	r.refuse = true
	r.mu.Unlock()
	try("a text that is refused", path, tok, "question-key-0002", ask("x"), 422, "REFUSED <nil> REFUSED TEXT_REFUSED 0")
	try("once more", path, tok, "question-key-0002", ask("x"), 422, "REFUSED <nil> REFUSED TEXT_REFUSED 0")
	try("another text", path, tok, "question-key-0002", ask("y"), 409, "REFUSED <nil> REFUSED IDEMPOTENCY_CONFLICT 0")
	r.mu.Lock()
	r.policy = func(w http.ResponseWriter, _ []byte, _ string) bool { w.WriteHeader(500); return true }
	r.mu.Unlock()
	try("a service is away", path, tok, "question-key-0003", ask("x"), 503, "")
	s := r.session(id)
	s.mu.Lock()
	s.pending = maxOpenTasks
	s.mu.Unlock()
	try("too many at once", path, tok, "question-key-0004", ask("x"), 429, "")
	s.mu.Lock()
	s.pending = 0
	s.end()
	s.mu.Unlock()
	try("the session has ended", path, tok, "question-key-0005", ask("x"), 409, "REFUSED <nil> REFUSED SESSION_ENDED 0")
}

// A person's questions have a pace, refused ones counted, so that nobody fills the disk with refusals.
func TestThePaceOfAPerson(t *testing.T) {
	r := newRig(t, nil)
	g := r.gateway()
	if r.pace != 30 {
		t.Errorf("%d questions a minute", r.pace)
	}
	g.mu.Lock()
	g.pace = r.pace
	g.mu.Unlock()
	ada, bob := r.signIn("person-ada"), r.signIn("person-bob")
	r.allow(ada, false)
	path := sessions + "/" + r.open(ada) + "/tasks"
	for i := range 32 {
		st, out, raw := r.call("POST", path, ada, "question-key-0001", ask("x"))
		if i < 30 && st != 403 || i >= 30 && (st != 429 || out["code"] != "RATE_LIMITED") {
			t.Fatalf("question %d: %d %s", i+1, st, raw)
		}
	}
	if asked, _ := r.counts(); len(r.lines()) != 30 || asked != 30 {
		t.Errorf("%d lines, policy-decision asked %d times", len(r.lines()), asked)
	}
	if st, _, _ := r.call("POST", sessions+"/"+r.open(bob)+"/tasks", bob, "question-key-0001", ask("x")); st != 403 {
		t.Errorf("another person: %d", st)
	}
	person, _ := r.reg.Check(ada, ownName, time.Now())
	g.mu.Lock()
	g.asked[person.ShortID()][0] = time.Now().Add(-time.Minute)
	g.mu.Unlock()
	for _, want := range []int{403, 429} { // one place is free again
		if st, _, _ := r.call("POST", path, ada, "question-key-0001", ask("x")); st != want {
			t.Errorf("a minute after the first: %d", st)
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sweep(time.Now().Add(2 * time.Minute)); len(g.asked) != 0 {
		t.Error("kept for longer than a minute")
	}
}

// A body costs memory before anything in it is known, so a wrong one counts too.
func TestAWrongBodyCountsForThePace(t *testing.T) {
	r := newRig(t, nil)
	tok := r.signIn("person-ada")
	path := sessions + "/" + r.open(tok) + "/tasks"
	g := r.gateway()
	g.mu.Lock()
	g.pace = 2
	g.mu.Unlock()
	for i, want := range []int{400, 400, 429} {
		if st, _, raw := r.call("POST", path, tok, "question-key-0001", `{"text":[{}]}`); st != want {
			t.Errorf("body %d: %d %s", i+1, st, raw)
		}
	}
}

// slowRecord lets the test stand between a line and the disk.
type slowRecord struct {
	Record
	stands chan record.Entry
	goOn   chan bool
}

func (h *slowRecord) Write(e, late record.Entry) error {
	h.stands <- e
	<-h.goOn
	return h.Record.Write(e, late)
}

// Until its line is on the disk, neither a reply nor an answer goes out.
func TestTheLineComesFirst(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = func(id string) m { return answered(id, 0, 30) }
	h := &slowRecord{r.gateway().c.Record, make(chan record.Entry, 10), make(chan bool)}
	r.gateway().c.Record = h
	defer close(h.goOn)
	tok := r.signIn("person-ada")
	id := r.open(tok)
	s := r.session(id)
	replies := make(chan int, 1)
	press := func() {
		go func() {
			st, _, _ := r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question))
			replies <- st
		}()
	}
	line := func(kind string) {
		t.Helper()
		select {
		case e := <-h.stands:
			if e.Kind != kind {
				t.Fatalf("a line %s instead of %s", e.Kind, kind)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no line %s", kind)
		}
		time.Sleep(50 * time.Millisecond) // what goes out too early is out by now
	}
	reply := func(kind string, want int) {
		t.Helper()
		line(kind)
		if len(replies) != 0 {
			t.Errorf("a reply before %s", kind)
		}
		h.goOn <- true
		if st := <-replies; st != want {
			t.Errorf("%s: %d", kind, st)
		}
	}
	press()
	reply(record.Refused, 403)
	r.allow(tok, true)
	press()
	reply(record.Taken, 202)
	line(record.Ended)
	if s.keeps("answer.ended") || s.keeps("MARKED-ANSWER") || s.keeps("TASK_STATE_COMPLETED") {
		t.Error("the end can be read before its line")
	}
	h.goOn <- true
	if !soon(func() bool { return s.keeps("MARKED-ANSWER") }) {
		t.Error("no answer")
	}
}

func TestNoAnswerWithoutItsLine(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = func(id string) m { r.spoil(); return answered(id, 0, 30) } // the disk goes while the task runs
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	id := r.open(tok)
	path := sessions + "/" + id + "/tasks"
	if st, _, raw := r.call("POST", path, tok, "question-key-0001", ask(question)); st != 202 {
		t.Fatalf("%d %s", st, raw)
	}
	_, frames := r.read(id, tok, "", "answer.ended")
	last := frames[len(frames)-1].data
	display, _ := last["display"].(m)
	if _, refs := last["evidenceRefs"]; refs || display["textExpired"] != true || display["text"] != nil || fmt.Sprint(display["ending"]) != "map[retryable:false word:ANSWERED]" ||
		last["lineOrigin"] != "SYSTEM" || strings.Contains(fmt.Sprint(frames), "MARKED") {
		t.Errorf("%v", last)
	}
	if st, _, raw := r.call("GET", path+"/task.1/passages", tok, "", ""); st != 404 || r.resolved != 0 {
		t.Errorf("the words of its source: %d %s", st, raw)
	}
	// While the record is broken nobody is asked, and no line is owed for it.
	asked, posts := r.counts()
	for _, key := range []string{"question-key-0001", "question-key-0002"} {
		if st, out, raw := r.call("POST", path, tok, key, ask(question)); st != 503 || out["code"] != "STORE_UNAVAILABLE" || out["retryable"] != true {
			t.Errorf("a question meanwhile: %d %s", st, raw)
		}
	}
	if a, p := r.counts(); a != asked || p != posts {
		t.Error("somebody was asked")
	}
	r.mu.Lock()
	r.snapshot = func(id string) m { return answered(id, 0, 30) }
	r.mu.Unlock()
	if r.mend(); !r.writable() {
		t.Fatal("it doesn't come back")
	}
	if got := r.lines(); len(got) != 2 || short(got[1]) != "ENDED task.1 ANSWERED RECORD_NOT_WRITABLE 0" {
		t.Errorf("%v", got)
	}
	if st, _, raw := r.call("POST", path, tok, "question-key-0002", ask(question)); st != 202 {
		t.Errorf("after it: %d %s", st, raw)
	}
	if !soon(func() bool { return r.session(id).keeps("MARKED-ANSWER") }) {
		t.Error("no answer after it")
	}
}

// The write of its line can last longer than the answer's time.
func TestAnAnswerWhoseTimeEndsMeanwhile(t *testing.T) {
	r := newRig(t, nil)
	tok := r.signIn("person-ada")
	s := r.session(r.open(tok))
	person, _ := r.reg.Check(tok, ownName, time.Now())
	late := &task{id: "task.1", state: "TASK_STATE_WORKING"}
	r.gateway().take(s, person, late, &snapshot{state: "TASK_STATE_COMPLETED", ending: m{"word": "ANSWERED"}, text: "MARKED", refs: []any{m{}}, until: time.Now()}, "c")
	s.mu.Lock()
	defer s.mu.Unlock()
	all := ""
	for _, f := range s.frames {
		all += string(f.data)
	}
	if strings.Contains(all, "MARKED") || !strings.Contains(all, `"textExpired":true`) || len(late.refs) != 0 {
		t.Errorf("%s", all)
	}
}

func TestNoReplyWithoutItsLine(t *testing.T) {
	for name, right := range map[string]bool{"a question that was taken": true, "a refusal": false} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			r.snapshot = inState("TASK_STATE_WORKING")
			tok := r.signIn("person-ada")
			r.allow(tok, right)
			path := sessions + "/" + r.open(tok) + "/tasks"
			r.mu.Lock()
			r.policy = func(http.ResponseWriter, []byte, string) bool { r.spoil(); return false }
			r.mu.Unlock()
			st, out, raw := r.call("POST", path, tok, "question-key-0001", ask(question))
			if st != 503 || out["code"] != "STORE_UNAVAILABLE" || out["retryable"] != true || out["taskId"] != nil {
				t.Errorf("%d %s", st, raw)
			}
			r.mu.Lock()
			r.policy = nil
			r.mu.Unlock()
			if r.mend(); !r.writable() {
				t.Fatal("it doesn't come back")
			}
			want, lines := 202, []string{"TAKEN task.1 <nil> <nil> 0"}
			if !right {
				want, lines = 403, []string{"REFUSED <nil> REFUSED FORBIDDEN 0", "REFUSED <nil> REFUSED FORBIDDEN 0"}
			}
			st, out, raw = r.call("POST", path, tok, "question-key-0001", ask(question)) // the same key, as the page does it
			if st != want || right && out["taskId"] != "task.1" {
				t.Errorf("the same key: %d %s", st, raw)
			}
			var got []string
			for _, x := range r.lines() {
				got = append(got, short(x))
			}
			if _, posts := r.counts(); fmt.Sprint(got) != fmt.Sprint(lines) || right && posts != 1 {
				t.Errorf("%d tasks, %v", posts, got)
			}
		})
	}
}
