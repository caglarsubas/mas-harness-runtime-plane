package gateway

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const tooLong = 300 * time.Millisecond

func limited(c *Config) { c.AnswerLimit = tooLong }

// asks opens a session, asks one question and gives the session's id.
func (r *rig) asks(tok string) string {
	r.t.Helper()
	r.allow(tok, true)
	id := r.open(tok)
	if st, _, raw := r.call("POST", sessions+"/"+id+"/tasks", tok, "question-key-0001", ask(question)); st != 202 {
		r.t.Fatalf("ask: %d %s", st, raw)
	}
	return id
}

func (r *rig) says(snapshot func(string) m) { r.mu.Lock(); defer r.mu.Unlock(); r.snapshot = snapshot }

// Whatever the task service does, a question has one end, and an answer that comes after it is not shown.
func TestAQuestionEndsInTime(t *testing.T) {
	for name, snapshot := range map[string]func(string) m{
		"it works on and on":    inState("TASK_STATE_WORKING"),
		"it has lost the task":  func(string) m { return m{"code": "NOT_FOUND"} },
		"it doesn't reply":      func(id string) m { time.Sleep(3 * tooLong); return answered(id, 0, 30) },
		"it waits for a person": inState("TASK_STATE_INPUT_REQUIRED"),
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, limited)
			r.snapshot = snapshot
			tok := r.signIn("person-ada")
			begun := time.Now()
			id := r.asks(tok)
			_, frames := r.read(id, tok, "", "answer.ended")
			took := time.Since(begun)
			if len(frames) == 0 || frames[len(frames)-1].event != "answer.ended" {
				t.Fatalf("no end: %v", frames)
			}
			if took < tooLong || took > 3*tooLong {
				t.Errorf("the end came after %v", took)
			}
			last := frames[len(frames)-1].data
			if fmt.Sprint(last["display"]) != "map[ending:map[reason:END_NOT_READ_IN_TIME retryable:true word:NOT_ANSWERED]]" ||
				last["lineOrigin"] != "SYSTEM" || last["taskId"] != "task.1" || last["evidenceRefs"] != nil {
				t.Errorf("%v", last)
			}
			s := r.session(id)
			if !soon(func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.state == "IDLE" }) || !s.keeps("TASK_STATE_COMPLETED") {
				t.Error("the task stays open")
			}

			// The task service is back, with an answer.
			reads := 0
			r.says(func(id string) m { reads++; return answered(id, 0, 30) })
			time.Sleep(100 * time.Millisecond)
			r.mu.Lock()
			if reads != 0 {
				t.Errorf("read %d times after the end", reads)
			}
			r.mu.Unlock()
			path := sessions + "/" + id
			if st, out, raw := r.call("POST", path+"/tasks", tok, "question-key-0001", ask(question)); st != 202 || out["taskId"] != "task.1" {
				t.Errorf("the same key: %d %s", st, raw)
			}
			if st, _, raw := r.call("GET", path+"/tasks/task.1/passages", tok, "", ""); st != 404 || r.resolved != 0 {
				t.Errorf("the words of its sources: %d %s", st, raw)
			}
			if _, _, raw := r.call("GET", path, tok, "", ""); !strings.Contains(raw, "END_NOT_READ_IN_TIME") || strings.Contains(raw, "operationId") {
				t.Errorf("the session: %s", raw)
			}
			_, again := r.read(id, tok, "", "answer.ended") // the events once more, from the start
			if len(again) == 0 || fmt.Sprint(again[len(again)-1]) != fmt.Sprint(frames[len(frames)-1]) {
				t.Errorf("the events again: %v", again)
			}
			if got := r.lines(); len(got) != 2 || short(got[1]) != "ENDED task.1 NOT_ANSWERED END_NOT_READ_IN_TIME 0" {
				t.Errorf("%v", got)
			}
			if s.keeps("MARKED-ANSWER") {
				t.Error("an answer after the end")
			}

			// A new question has a time of its own.
			if st, out, raw := r.call("POST", path+"/tasks", tok, "question-key-0002", ask(question)); st != 202 || out["taskId"] != "task.2" {
				t.Errorf("a new question: %d %s", st, raw)
			}
			if !soon(func() bool { return s.keeps("MARKED-ANSWER") }) {
				t.Error("no answer to a new question")
			}
		})
	}
}

// Nobody reads a task with a token that has ended, and the question ends all the same.
func TestAQuestionEndsInTimeWithoutAToken(t *testing.T) {
	r := newRig(t, limited)
	r.snapshot = inState("TASK_STATE_WORKING")
	id := r.asks(r.signIn("person-ada"))
	s := r.session(id)
	s.mu.Lock()
	s.bearer.Expires = time.Now()
	s.mu.Unlock()
	if !soon(func() bool { return s.keeps("END_NOT_READ_IN_TIME") }) {
		t.Error("no end")
	}
	if got := r.lines(); len(got) != 2 || short(got[1]) != "ENDED task.1 NOT_ANSWERED END_NOT_READ_IN_TIME 0" {
		t.Errorf("%v", got)
	}
}

// Without the record's line the person still gets this end, for it holds no answer. The line comes later.
func TestAnEndInTimeWithoutItsLine(t *testing.T) {
	r := newRig(t, limited)
	r.snapshot = func(id string) m { r.spoil(); return inState("TASK_STATE_WORKING")(id) }
	id := r.asks(r.signIn("person-ada"))
	if s := r.session(id); !soon(func() bool { return s.keeps("END_NOT_READ_IN_TIME") }) {
		t.Fatal("no end")
	}
	if got := r.lines(); len(got) != 1 {
		t.Errorf("%v", got)
	}
	if r.mend(); !r.writable() {
		t.Fatal("the record doesn't come back")
	}
	if got := r.lines(); len(got) != 2 || short(got[1]) != "ENDED task.1 NOT_ANSWERED END_NOT_READ_IN_TIME 0" {
		t.Errorf("%v", got)
	}
}

// The word is the gateway's own: from the task service it is refused.
func TestTheWordIsTheGatewaysOwn(t *testing.T) {
	x := m{"state": "TASK_STATE_COMPLETED", "ending": m{"word": "NOT_ANSWERED", "operationId": "operation.1", "retryable": true, "reason": "END_NOT_READ_IN_TIME"}}
	if _, err := readSnapshot(x, time.Now()); err == nil {
		t.Error("taken from the task service")
	}
	x["ending"].(m)["reason"] = "INDEX_STALE"
	if _, err := readSnapshot(x, time.Now()); err != nil {
		t.Error(err)
	}
}

func TestALimitThatIsNone(t *testing.T) {
	c := newRig(t, nil).gateway().c
	for limit, good := range map[time.Duration]bool{0: false, -time.Second: false, time.Hour + 1: false, time.Hour: true, time.Second: true} {
		if c.AnswerLimit = limit; good != (func() bool { _, err := New(c); return err == nil })() {
			t.Errorf("a limit of %v", limit)
		}
	}
}
