package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"planeon/runtime/internal/identity"
	"planeon/runtime/internal/testnet"
	"planeon/runtime/internal/testsignin"
)

// These tests came from the first independent reading: each holds a guard that
// was missing or that no test had held.

const sessions = "/experience/v1/sessions"

func (r *rig) gateway() *Gateway { return r.gw.Config.Handler.(*Gateway) }

func (r *rig) session(id string) *session {
	g := r.gateway()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sessions[id]
}

// keeps says whether the session holds an answer's text; it asks no route and tidies nothing.
func (s *session) keeps(text string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.frames {
		if strings.Contains(string(f.data), text) {
			return true
		}
	}
	return false
}

func soon(what func() bool) bool {
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if what() {
			return true
		}
	}
	return false
}

func inState(state string) func(string) m {
	return func(id string) m {
		return m{"taskId": id, "state": state, "version": 2, "snapshotAt": time.Now().UnixMilli(), "cancelRequested": false}
	}
}

func TestOnlyTheExactFormCounts(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = inState("TASK_STATE_FAILED")
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	path := sessions + "/" + r.open(tok) + "/tasks"
	at := func(evaluated, expires time.Duration) func(m) {
		return func(a m) {
			a["evaluatedAt"], a["expiresAt"] = stamp(time.Now().Add(evaluated)), stamp(time.Now().Add(expires))
		}
	}
	n := 0
	for _, c := range []struct {
		name    string
		allowed bool
		status  int
		change  func(m)
	}{
		{"the exact yes", true, 202, func(m) {}},
		{"the exact no", false, 403, func(m) {}},
		{"judged before it was asked", true, 503, at(-2*time.Second, -time.Second)},
		{"judged before it was asked, not over", true, 503, at(-10*time.Second, 20*time.Second)},
		{"judged two seconds from now", true, 503, at(2*time.Second, 3*time.Second)},
		{"another organization", true, 503, func(a m) { a["organizationId"] = "tenant.b" }},
		{"a yes with a reason", true, 503, func(a m) { a["reasonCode"] = "DEFAULT_DENY" }},
		{"no reasonCode", true, 503, func(a m) { delete(a, "reasonCode") }},
		{"no reasonCode, another member", true, 503, func(a m) { delete(a, "reasonCode"); a["reason"] = nil }},
		{"another form", true, 503, func(a m) { a["schemaVersion"] = "harness.planeon.ai/policy-decision/v1" }},
		{"no form", true, 503, func(a m) { delete(a, "schemaVersion") }},
		{"a member too many", true, 503, func(a m) { a["condition"] = "x" }},
		{"an obligation", true, 503, func(a m) { a["obligations"] = []any{"watch.this-person"} }},
		{"no list of obligations", true, 503, func(a m) { a["obligations"] = nil }},
		{"no decision's id", true, 503, func(a m) { a["decisionId"] = "decision.1" }},
		{"no policy's digest", true, 503, func(a m) { a["policyDigest"] = "sha256:1" }},
		{"a year ago", true, 503, at(-8760*time.Hour, -8760*time.Hour+time.Second)},
		{"over for a minute", true, 503, at(-62*time.Second, -time.Minute)},
		{"in a minute", true, 503, at(time.Minute, 62*time.Second)},
		{"for an hour", true, 503, at(0, time.Hour)},
		{"ends before it begins", true, 503, at(time.Second, -time.Second)},
		{"parts of a second", true, 503, func(a m) { a["evaluatedAt"] = strings.Replace(a["evaluatedAt"].(string), "Z", ".5Z", 1) }},
		{"a no without a reason", false, 503, func(a m) { a["reasonCode"] = nil }},
		{"a no with the word of a yes", false, 503, func(a m) { a["reasonCode"] = "ALLOW" }},
		{"a no with a word of its own", false, 403, func(a m) { a["reasonCode"] = "NOT_ON_SUNDAYS" }},
		{"a no of a year ago", false, 503, at(-8760*time.Hour, -8760*time.Hour+time.Second)},
	} {
		r.mu.Lock()
		r.policy = func(w http.ResponseWriter, body []byte, person string) bool {
			a := policyReply(person, body, c.allowed, time.Now())
			c.change(a)
			_ = json.NewEncoder(w).Encode(a)
			return true
		}
		r.mu.Unlock()
		n++
		if st, _, raw := r.call("POST", path, tok, fmt.Sprintf("question-key-%04d", n), ask(question)); st != c.status {
			t.Errorf("%s: %d instead of %d, %s", c.name, st, c.status, raw)
		}
	}
	if _, posts := r.counts(); posts != 1 {
		t.Errorf("%d questions went out instead of 1", posts)
	}
}

// policy-decision cuts the time of its judgement to the whole second and gives
// a yes one second, so an honest yes can be over when it arrives.
func TestAnHonestYesCanBeOverWhenItArrives(t *testing.T) {
	r := newRig(t, func(c *Config) { c.CallLimit = 4 * time.Second })
	r.snapshot = inState("TASK_STATE_FAILED")
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	r.mu.Lock()
	r.policy = func(w http.ResponseWriter, body []byte, person string) bool {
		at := time.Now()
		time.Sleep(time.Until(at.Truncate(time.Second).Add(1050 * time.Millisecond)))
		_ = json.NewEncoder(w).Encode(policyReply(person, body, true, at))
		return true
	}
	r.mu.Unlock()
	if st, _, raw := r.call("POST", sessions+"/"+r.open(tok)+"/tasks", tok, "question-key-0001", ask(question)); st != 202 {
		t.Errorf("%d %s", st, raw)
	}
}

func TestNoQuestionLeavesAfterTheSignOut(t *testing.T) {
	for name, again := range map[string]bool{"a new question": false, "the same key again": true} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			r.snapshot = inState("TASK_STATE_FAILED")
			tok := r.signIn("person-ada")
			r.allow(tok, true)
			s := sessions + "/" + r.open(tok)
			if again {
				if st, _, raw := r.call("POST", s+"/tasks", tok, "question-key-0001", ask(question)); st != 202 {
					t.Fatalf("%d %s", st, raw)
				}
			}
			_, before := r.counts()
			asked, release := make(chan bool), make(chan bool)
			r.mu.Lock()
			r.policy = func(http.ResponseWriter, []byte, string) bool { close(asked); <-release; return false }
			r.mu.Unlock()
			got := make(chan string, 1)
			go func() {
				st, out, raw := r.call("POST", s+"/tasks", tok, "question-key-0001", ask(question))
				got <- fmt.Sprint(st, out["code"], strings.Contains(raw, "task.1"))
			}()
			<-asked
			if st, _, _ := r.call("DELETE", s, tok, "", ""); st != 204 {
				t.Errorf("sign out: %d", st)
			}
			close(release)
			if g := <-got; g != fmt.Sprint(409, "SESSION_ENDED", false) {
				t.Errorf("the question: %s", g)
			}
			if _, posts := r.counts(); posts != before {
				t.Error("the question left after the sign-out")
			}
		})
	}
}

// page is a page's connection in the test's hand: it sees each write and its time limit.
type page struct {
	mu     sync.Mutex
	limit  time.Time
	text   strings.Builder
	before func(text string, limit time.Time)
	flush  func(text string) error // nil: each one goes well
}

func (p *page) Header() http.Header { return http.Header{} }
func (p *page) WriteHeader(int)     {}
func (p *page) FlushError() error {
	if p.flush == nil {
		return nil
	}
	p.mu.Lock()
	text := p.text.String()
	p.mu.Unlock()
	return p.flush(text)
}
func (p *page) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.limit = t
	return nil
}
func (p *page) Write(b []byte) (int, error) {
	p.mu.Lock()
	limit := p.limit
	p.mu.Unlock()
	p.before(string(b), limit)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.text.Write(b)
}
func (p *page) seen(text string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Contains(p.text.String(), text)
}

// listen opens the stream on such a connection. The channel closes at the stream's end.
func (r *rig) listen(id, tok string, p *page) (ended chan bool, leave func()) {
	return r.listenAfter("", id, tok, p)
}

func (r *rig) listenAfter(last, id, tok string, p *page) (ended chan bool, leave func()) {
	ctx, cancel := context.WithCancel(context.Background())
	q := httptest.NewRequest("GET", sessions+"/"+id+"/events", nil).WithContext(ctx)
	q.Header.Set("Authorization", "Bearer "+tok)
	if last != "" {
		q.Header.Set("Last-Event-ID", last)
	}
	ended = make(chan bool)
	go func() { r.gateway().ServeHTTP(p, q); close(ended) }()
	return ended, cancel
}

func TestNothingMoreIsSentAfterTheSignOut(t *testing.T) {
	r := newRig(t, nil)
	at, tok := r.answeredTask("person-ada")
	id := strings.Split(at, "/")[4]
	s := r.session(id)
	if !s.keeps("MARKED-ANSWER") {
		t.Fatal("no answer to begin with")
	}
	// This page is slow: it stands at the first frame while its person signs out.
	stands, goOn := make(chan bool), make(chan bool)
	var once sync.Once
	p := &page{before: func(string, time.Time) { once.Do(func() { close(stands); <-goOn }) }}
	ended, leave := r.listen(id, tok, p)
	defer leave()
	<-stands
	if st, _, _ := r.call("DELETE", sessions+"/"+id, tok, "", ""); st != 204 {
		t.Errorf("sign out: %d", st)
	}
	if s.keeps("MARKED-ANSWER") {
		t.Error("the text is still in memory")
	}
	close(goOn)
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Error("the stream goes on")
	}
	if p.seen("MARKED-ANSWER") {
		t.Error("the text went out after the sign-out")
	}
}

// A page that reads slowly has a part of the answer when its person signs out.
// It gets what the system's buffer holds, and nothing after that.
func TestTheSignOutCutsAnAnswerThatIsBeingWritten(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = func(id string) m {
		a := answered(id, 0, 30)
		a["ending"].(m)["text"] = strings.Repeat("é", 250_000) // twice what the connection holds
		return a
	}
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	id := r.open(tok)
	s := r.session(id)
	r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question))
	if !soon(func() bool { return s.keeps("é") }) {
		t.Fatal("no answer")
	}
	q, _ := http.NewRequest("GET", r.gw.URL+sessions+"/"+id+"/events", nil)
	q.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(q)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	stands := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.writing) == 1
	}
	if !soon(func() bool { was := stands(); time.Sleep(50 * time.Millisecond); return was && stands() }) {
		t.Fatal("the write doesn't stand still")
	}
	if st, _, _ := r.call("DELETE", sessions+"/"+id, tok, "", ""); st != 204 {
		t.Errorf("sign out: %d", st)
	}
	if !soon(func() bool { return !stands() }) { // nobody has read on: only the sign-out can have ended it
		t.Error("the write goes on")
	}
	if b, err := io.ReadAll(res.Body); err == nil || len(b) > 300_000 {
		t.Errorf("%d bytes after the sign-out, %v", len(b), err)
	}
}

func TestATextIsWrittenUnderItsOwnLimit(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = func(id string) m { return answered(id, 0, 3) }
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	id := r.open(tok)
	var mu sync.Mutex
	limits := map[string]time.Duration{}
	p := &page{before: func(text string, limit time.Time) {
		mu.Lock()
		defer mu.Unlock()
		for _, kind := range []string{"notice.delivered", "answer.ended"} {
			if strings.Contains(text, "event: "+kind+"\n") {
				limits[kind] = time.Until(limit)
			}
		}
	}}
	ended, leave := r.listen(id, tok, p)
	r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question))
	if !soon(func() bool { return p.seen("MARKED-ANSWER") }) {
		t.Fatal("no answer")
	}
	leave()
	<-ended
	if l := limits["answer.ended"]; l <= 0 || l > 3*time.Second {
		t.Errorf("the text may be written for %s, it ends in three seconds", l)
	}
	if l := limits["notice.delivered"]; l < 20*time.Second {
		t.Errorf("another frame may be written for %s", l)
	}
}

func TestTheTextLeavesMemoryWithoutAReader(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = func(id string) m { return answered(id, 28_700, 30) }
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	id := r.open(tok)
	s := r.session(id)
	r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question))
	if !soon(func() bool { return s.keeps("MARKED-ANSWER") }) {
		t.Fatal("no answer")
	}
	if !soon(func() bool { return !s.keeps("MARKED-ANSWER") }) {
		t.Error("nobody reads, and the text stays")
	}
}

func TestASessionWithALostTaskIsForgotten(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = inState("TASK_STATE_WORKING") // for ever
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	id := r.open(tok)
	r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question))
	g, s := r.gateway(), r.session(id)
	sweep := func(in time.Duration) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.sweep(time.Now().Add(in))
	}
	if sweep(47 * time.Hour); r.session(id) == nil {
		t.Error("forgotten while its task is open and its time is not over")
	}
	s.mu.Lock()
	s.pending++
	s.mu.Unlock()
	if sweep(50 * time.Hour); r.session(id) == nil {
		t.Error("forgotten while a question is on its way")
	}
	s.mu.Lock()
	s.pending--
	s.mu.Unlock()
	if sweep(50 * time.Hour); r.session(id) != nil {
		t.Error("kept with its person's token, though its time is over")
	}
}

func TestTheKeysOfAPersonHaveABound(t *testing.T) {
	r := newRig(t, nil)
	ada, bob := r.signIn("person-ada"), r.signIn("person-bob")
	_, bobs, _ := r.openWith(bob, "open-session-key-0")
	newest := ""
	for i := range 1000 {
		st, id, raw := r.openWith(ada, fmt.Sprintf("open-session-key-%04d", i))
		if st != 201 {
			t.Fatalf("opening %d: %d %s", i+1, st, raw)
		}
		newest = id
	}
	if st, _, raw := r.openWith(ada, "open-session-key-1000"); st != 429 || !strings.Contains(raw, "RATE_LIMITED") {
		t.Errorf("one more: %d %s", st, raw)
	}
	if st, id, _ := r.openWith(ada, "open-session-key-0999"); st != 201 || id != newest {
		t.Errorf("the newest key again: %d %s", st, id)
	}
	if st, _, _ := r.openWith(ada, "open-session-key-0000"); st != 404 {
		t.Errorf("the oldest key, its session is gone: %d", st)
	}
	if st, id, _ := r.openWith(bob, "open-session-key-0"); st != 201 || id != bobs {
		t.Errorf("another person's key: %d", st)
	}
	g := r.gateway()
	g.mu.Lock()
	g.sweep(time.Now().Add(25 * time.Hour))
	left := len(g.opened)
	g.mu.Unlock()
	if left != 0 {
		t.Errorf("after a day %d stay", left)
	}
	if st, _, raw := r.openWith(ada, "open-session-key-1000"); st != 201 {
		t.Errorf("a day later: %d %s", st, raw)
	}
}

func TestTheLimitsOfASession(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = inState("TASK_STATE_WORKING")
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	id := r.open(tok)
	s, path := r.session(id), sessions+"/"+id+"/tasks"
	free := func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.streams == 0 }
	if !soon(free) {
		t.Fatal("a stream that was left still counts")
	}
	stream := func() *http.Response {
		q, _ := http.NewRequest("GET", r.gw.URL+sessions+"/"+id+"/events", nil)
		q.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	var eight []*http.Response
	for i := range 8 {
		eight = append(eight, stream())
		if st := eight[i].StatusCode; st != 200 {
			t.Errorf("stream %d: %d", i+1, st)
		}
	}
	ninth := stream()
	if b, _ := io.ReadAll(io.LimitReader(ninth.Body, 500)); ninth.StatusCode != 429 || !strings.Contains(string(b), "RATE_LIMITED") {
		t.Errorf("stream 9: %d", ninth.StatusCode)
	}
	for _, res := range append(eight, ninth) {
		res.Body.Close()
	}
	if !soon(free) {
		t.Error("streams that were left still count")
	}
	for i := range 9 {
		st, out, raw := r.call("POST", path, tok, fmt.Sprintf("question-key-%04d", i), ask(question))
		if i < 8 && st != 202 || i == 8 && (st != 429 || out["code"] != "RATE_LIMITED") {
			t.Errorf("open task %d: %d %s", i+1, st, raw)
		}
	}
}

func TestRefusedQuestionsCount(t *testing.T) {
	r := newRig(t, nil)
	r.refuse = true
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	path := sessions + "/" + r.open(tok) + "/tasks"
	for i := range 201 {
		st, out, raw := r.call("POST", path, tok, fmt.Sprintf("question-key-%04d", i), ask(question))
		if i < 200 && (st != 422 || out["code"] != "TEXT_REFUSED") || i == 200 && (st != 409 || out["code"] != "SESSION_FULL") {
			t.Fatalf("question %d: %d %s", i+1, st, raw)
		}
	}
}

func TestNoQuestionBeforeTheNotice(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = inState("TASK_STATE_FAILED")
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	_, id, _ := r.openWith(tok, "open-session-key-1")
	notice := func() any {
		_, out, _ := r.call("GET", sessions+"/"+id, tok, "", "")
		n, _ := out["notice"].(m)
		return n["deliveredBeforeSeq"]
	}
	if n := notice(); n != nil {
		t.Errorf("nobody has read, and the notice counts as delivered before %v", n)
	}
	st, out, raw := r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question))
	if asked, _ := r.counts(); st != 409 || out["code"] != "NOTICE_NOT_DELIVERED" || asked != 0 {
		t.Errorf("a question before the notice: %d %s", st, raw)
	}
	r.read(id, tok, "", "notice.delivered")
	if !soon(func() bool { return notice() == float64(3) }) {
		t.Errorf("delivered before %v", notice())
	}
	if st, _, raw := r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question)); st != 202 {
		t.Errorf("after the notice: %d %s", st, raw)
	}
}

// Only the notice itself counts, and only when all of it has gone out.
func TestWhatIsNoNotice(t *testing.T) {
	const notice = "event: notice.delivered\n"
	for name, c := range map[string]struct {
		after string
		page  func(goOn chan bool) *page
		begun string // what the page has when the question comes
	}{
		"the frame before it": {"", func(goOn chan bool) *page {
			return &page{flush: func(text string) error {
				if strings.Contains(text, "event: ") {
					return errors.New("gone")
				}
				return nil
			}}
		}, "event: session.state\n"},
		"a stream that begins behind it": {"2", func(goOn chan bool) *page { return &page{} }, ": still here\n"},
		"a write that fails": {"", func(goOn chan bool) *page {
			return &page{flush: func(text string) error {
				if strings.Contains(text, notice) {
					return errors.New("gone")
				}
				return nil
			}}
		}, notice},
		"a write that stands still": {"", func(goOn chan bool) *page {
			return &page{flush: func(text string) error {
				if strings.Contains(text, notice) {
					<-goOn
				}
				return nil
			}}
		}, notice},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			r.snapshot = inState("TASK_STATE_FAILED")
			tok := r.signIn("person-ada")
			r.allow(tok, true)
			_, id, _ := r.openWith(tok, "open-session-key-1")
			goOn := make(chan bool)
			p := c.page(goOn)
			p.before = func(string, time.Time) {}
			ended, leave := r.listenAfter(c.after, id, tok, p)
			if !soon(func() bool { return p.seen(c.begun) }) {
				t.Fatal("the stream doesn't begin")
			}
			st, out, raw := r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question))
			if asked, _ := r.counts(); st != 409 || out["code"] != "NOTICE_NOT_DELIVERED" || asked != 0 {
				t.Errorf("a question: %d %s", st, raw)
			}
			close(goOn)
			leave()
			<-ended
			r.read(id, tok, "", "notice.delivered") // a stream from the beginning helps
			if st, _, raw := r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question)); st != 202 {
				t.Errorf("after the notice: %d %s", st, raw)
			}
		})
	}
}

// A page has the notice in its hand a moment before its stream knows that it went out.
func TestAQuestionWaitsForItsNotice(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = inState("TASK_STATE_FAILED")
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	_, id, _ := r.openWith(tok, "open-session-key-1")
	var once sync.Once
	p := &page{before: func(string, time.Time) {}, flush: func(text string) error {
		if strings.Contains(text, "event: notice.delivered\n") {
			once.Do(func() { time.Sleep(200 * time.Millisecond) })
		}
		return nil
	}}
	ended, leave := r.listen(id, tok, p)
	if !soon(func() bool { return p.seen("event: notice.delivered\n") }) {
		t.Fatal("no notice")
	}
	if st, _, raw := r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question)); st != 202 {
		t.Errorf("%d %s", st, raw)
	}
	leave()
	<-ended
}

// Four sessions whose tasks the task service has lost don't lock their person out.
func TestSessionsWithLostTasksMakeRoom(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = inState("TASK_STATE_WORKING") // for ever
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	var ids []string
	for i := range 4 {
		_, id, _ := r.openWith(tok, fmt.Sprintf("open-session-key-%d", i))
		r.read(id, tok, "", "notice.delivered")
		if st, _, raw := r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question)); st != 202 {
			t.Fatalf("ask: %d %s", st, raw)
		}
		ids = append(ids, id)
	}
	unused := func(id string, since time.Duration) {
		s := r.session(id)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.used = time.Now().Add(-since)
	}
	for i, id := range ids {
		unused(id, idleAfter-time.Duration(1+i)*time.Minute)
	}
	if st, _, raw := r.openWith(tok, "open-session-key-4"); st != 429 {
		t.Errorf("all four in use within two hours: %d %s", st, raw)
	}
	unused(ids[1], idleAfter+time.Minute)
	unused(ids[2], idleAfter+2*time.Minute)
	if st, _, raw := r.openWith(tok, "open-session-key-5"); st != 201 {
		t.Errorf("two unused for longer: %d %s", st, raw)
	}
	for i, id := range ids {
		if there := r.session(id) != nil; there != (i != 2) {
			t.Errorf("session %d is there: %t", i+1, there)
		}
	}
}

func TestAStreamEndsWithThePersonsToken(t *testing.T) {
	r := newRigWith(t, nil, func(o *testsignin.Options) { o.Lifetime = 2 * time.Second })
	begun, tok := time.Now(), r.signIn("person-ada")
	st, frames := r.read(r.open(tok), tok, "", "never")
	if took := time.Since(begun); st != 200 || len(frames) != 2 || took > 3*time.Second {
		t.Errorf("%d with %d frames after %s; the token lasts two seconds", st, len(frames), took)
	}
}

func TestAnExchangedTokenIsUsedToItsEndOnly(t *testing.T) {
	r := newRig(t, nil)
	g, tok := r.gateway(), r.signIn("person-ada")
	p, err := r.reg.Check(tok, ownName, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	next := func(p identity.Person, service, scope string) string {
		n, err := g.nextToken(context.Background(), p, tok, service, scope)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	first := next(p, policyName, "policy")
	if next(p, policyName, "policy") != first {
		t.Error("exchanged anew though it still counts")
	}
	g.tokensMu.Lock()
	for k, h := range g.tokens {
		h.until = time.Now()
		g.tokens[k] = h
	}
	g.tokensMu.Unlock()
	if next(p, policyName, "policy") == first {
		t.Error("used after its end")
	}
	p.Expires = time.Now().Add(time.Second) // the page's token ends before the exchanged one
	last := next(p, tasksName, "tasks")
	g.tokensMu.Lock()
	defer g.tokensMu.Unlock()
	for _, h := range g.tokens {
		if h.token == last && h.until.After(p.Expires) {
			t.Error("kept longer than the page's token")
		}
	}
}

// registryWith is the rig's registry with a change.
func (r *rig) registryWith(change func(m)) *identity.Registry {
	r.t.Helper()
	res, err := http.Get(r.signin.URL + "/registry.json")
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	var top m
	_ = json.NewDecoder(res.Body).Decode(&top)
	change(top)
	b, _ := json.Marshal(top)
	reg, err := identity.LoadRegistry(b)
	if err != nil {
		r.t.Fatal(err)
	}
	return reg
}

func refusedFor(c Config, word string) bool {
	_, err := New(c)
	return err != nil && strings.Contains(err.Error(), word)
}

// The registry may leave out a service that this gateway asks for no token.
func TestTheServicesThatTheRegistryNames(t *testing.T) {
	r := newRig(t, nil)
	c := r.gateway().c
	for _, x := range []struct {
		without string
		stated  bool
		good    bool
	}{{tasksName, true, true}, {tasksName, false, false}, {policyName, true, false}, {ownName, true, false}} {
		c.StatePerson = x.stated
		c.Registry = r.registryWith(func(top m) { delete(top["issuers"].([]any)[0].(m)["audiences"].(m), x.without) })
		if _, err := New(c); (err == nil) != x.good || !x.good && !refusedFor(c, x.without) {
			t.Errorf("without %s, stated %v: %v", x.without, x.stated, err)
		}
	}
}

// Anybody can send a bad token, so the lines about them have a bound.
func TestTheLogOfRefusedTokensHasABound(t *testing.T) {
	r := newRig(t, nil)
	g, now := r.gateway(), time.Now()
	lines := func(word string) int { return strings.Count(r.log.String(), word) }
	for range maxRefusals + 7 {
		g.noteRefusal("c", "TOKEN_MALFORMED", now)
	}
	if n := lines(`"reason":"TOKEN_MALFORMED"`); n != maxRefusals || lines("without a line") != 0 {
		t.Errorf("%d lines", n)
	}
	g.noteRefusal("c", "TOKEN_MALFORMED", now.Add(time.Minute))
	if n := lines(`"reason":"TOKEN_MALFORMED"`); n != maxRefusals+1 || lines(`"refused without a line","count":7`) != 1 {
		t.Errorf("a minute later: %d lines", n)
	}
	if g.tellRefusals(); lines("without a line") != 1 {
		t.Error("told twice")
	}
}

func TestExchangeGivesATokenOfAnotherIssuer(t *testing.T) {
	o := signInOptions()
	o.Issuer, o.OrganizationID = "https://127.0.0.1:2/tenant", "tenant.b"
	s, err := testsignin.New(o)
	if err != nil {
		t.Fatal(err)
	}
	other := testnet.NewServer(s)
	defer other.Close()
	var theirs string
	liar := testnet.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		_ = json.NewEncoder(w).Encode(m{"access_token": theirs, "token_type": "Bearer", "issued_token_type": accessType})
	}))
	defer liar.Close()
	r := newRig(t, func(c *Config) { c.TokenURL = liar.URL })
	// Both issuers, one for each organization, and each has a person of the same name. New refuses such a registry,
	// so it is put in afterwards: the check behind that one holds by itself.
	both := r.registryWith(func(one m) {
		var two m
		_ = json.Unmarshal(s.RegistryJSON(), &two)
		one["issuers"] = append(one["issuers"].([]any), two["issuers"].([]any)...)
	})
	c := r.gateway().c
	if c.Registry = both; !refusedFor(c, "one organization") {
		t.Error("a gateway for two organizations")
	}
	r.gateway().c.Registry = both
	theirs = exchangeAt(t, other.URL, r.signInAt(other.URL, "person-ada"), "policy")
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	st, _, raw := r.call("POST", sessions+"/"+r.open(tok)+"/tasks", tok, "question-key-0001", ask(question))
	if asked, _ := r.counts(); st != 503 || asked != 0 || !strings.Contains(r.log.String(), "EXCHANGE_ANOTHER_PERSON") {
		t.Errorf("%d %s", st, raw)
	}
}
