package gateway

import (
	"context"
	"crypto/sha256"
	"strings"
	"time"
	"unicode/utf8"

	"planeon/runtime/internal/identity"
	"planeon/runtime/internal/record"
	"planeon/runtime/internal/strict"
)

// entry begins a line of the record.
func entry(kind string, person identity.Person, session, correlation string) record.Entry {
	return record.Entry{Kind: kind, Time: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), OrganizationID: person.OrganizationID,
		PersonID: person.ShortID(), SessionID: session, CorrelationID: correlation}
}

// refuse says no to a question. The no is in the record before the person has
// it; without that the reply is another one. A no to the pace, and a service that
// is away, say nothing about the question: they have no line.
func (c *call) refuse(s *session, p *problem) {
	if p.status == 403 || p.status == 409 || p.status == 422 {
		e, outcome := entry(record.Refused, c.person, s.id, c.correlation), record.Refused
		e.Outcome, e.ReasonCode = &outcome, &p.code
		if c.g.c.Record.Write(e, e) != nil {
			p = storeAway
		}
	}
	c.fail(p)
}

// inPace counts a question of this person, unless there were too many in the last minute.
func (g *Gateway) inPace(person string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	times := g.asked[person]
	for len(times) > 0 && now.Sub(times[0]) >= time.Minute {
		times = times[1:]
	}
	if len(times) < g.pace {
		g.asked[person] = append(times, now)
		return true
	}
	return false
}

// newTask is route 4. The first check to fail answers: the person's pace, which
// counts a question before its body is read, the body, the key, the record, the
// session's state, its limits, the right to ask, the task service.
func (c *call) newTask(s *session) {
	if !c.g.inPace(s.person, time.Now()) {
		c.fail(rateLimited)
		return
	}
	text, p := c.body("text")
	if p == nil && (text == "" || utf8.RuneCountInString(text) > maxQuestion || strings.ContainsRune(text, 0)) {
		p = invalid
	}
	key, kp := c.key()
	if p == nil {
		p = kp
	}
	if p == nil && !c.g.c.Record.Writable() { // nobody is asked while the record takes no line
		p = storeAway
	}
	if p != nil {
		c.fail(p)
		return
	}
	g, digest, end := c.g, sha256.Sum256([]byte(text)), time.Now().Add(c.g.c.CallLimit)
	ctx, cancel := context.WithDeadline(c.r.Context(), end)
	defer cancel()
	var mine *reply
	var patience <-chan time.Time
	late := false
	for mine == nil {
		var notice <-chan struct{}
		s.mu.Lock()
		s.tidy(time.Now())
		first := s.keys[key]
		if first == nil {
			switch {
			case s.closed:
				p = sessionEnded
			case !s.noticed && s.telling > 0 && !late: // a page may ask before its stream knows that the notice went out
				notice = s.changed
			case !s.noticed: // nobody asks before the notice about the machine has gone out
				p = noticeMissing
			case len(s.keys) >= maxTasks:
				p = sessionFull
			case s.openTasks() >= maxOpenTasks:
				p = rateLimited
			default:
				mine = &reply{digest: digest, done: make(chan struct{})}
				s.keys[key], s.used = mine, time.Now()
				s.pending++
			}
		}
		s.mu.Unlock()
		if p != nil {
			c.refuse(s, p)
			return
		}
		if mine != nil {
			break
		}
		if notice != nil {
			if patience == nil {
				patience = time.After(noticeWait)
			}
			select {
			case <-notice:
			case <-patience:
				late = true
			case <-ctx.Done():
				late = true
			}
			continue
		}
		if first.digest != digest {
			c.refuse(s, conflict)
			return
		}
		select {
		case <-first.done:
		case <-ctx.Done():
			c.fail(taskServiceAway)
			return
		}
		if first.id == "" && !first.refused {
			continue // nothing was done under this key: this press is the first again
		}
		// The right is asked anew, so whoever has lost it does not get the old task.
		switch yes, err := g.mayAsk(ctx, c.person, c.token, c.correlation); {
		case err != nil:
			g.note(c.correlation, "question not sent", "reason", err.Error())
			c.fail(taskServiceAway)
		case !yes:
			g.note(c.correlation, "question refused", "reason", "RIGHT_REFUSED")
			c.refuse(s, forbidden)
		case s.over():
			c.refuse(s, sessionEnded)
		case first.refused:
			c.refuse(s, textRefused)
		case !g.c.Record.Writable(): // the first press may have no line yet
			c.fail(storeAway)
		default:
			writeJSON(c.w, 202, map[string]any{"taskId": first.id, "state": first.state})
		}
		return
	}

	id, state, p := c.start(ctx, end, s, key, text)
	var unwritten error
	if p == nil { // before the 202, and before anybody can write this task's end
		e := entry(record.Taken, c.person, s.id, c.correlation)
		e.TaskID = &id
		unwritten = g.c.Record.Write(e, e)
	}
	s.mu.Lock()
	s.pending--
	switch {
	case p == nil:
		mine.id, mine.state = id, state
		t := &task{id: id, state: state}
		s.tasks = append(s.tasks, t)
		if !s.closed {
			s.setState("ACTIVE", c.correlation)
			s.add("task.state", "SYSTEM", c.correlation, id, map[string]any{"state": state}, nil, time.Time{})
		}
		g.wg.Add(1)
		go g.watch(s, t, c.correlation, time.Now().Add(g.c.AnswerLimit))
	case p == textRefused:
		mine.refused = true
	default:
		delete(s.keys, key)
	}
	close(mine.done)
	s.mu.Unlock()
	if p != nil {
		c.refuse(s, p)
		return
	}
	g.note(c.correlation, "task started", "sessionId", s.id, "taskId", id)
	if unwritten != nil { // the same key gives the task once its line is on the disk
		c.fail(storeAway)
		return
	}
	writeJSON(c.w, 202, map[string]any{"taskId": id, "state": state})
}

func (c *call) start(ctx context.Context, end time.Time, s *session, key, text string) (id, state string, p *problem) {
	g := c.g
	no := func(why string, p *problem) (string, string, *problem) {
		g.note(c.correlation, "question not sent", "reason", why)
		return "", "", p
	}
	yes, err := g.mayAsk(ctx, c.person, c.token, c.correlation)
	if err != nil {
		return no(err.Error(), taskServiceAway)
	}
	if !yes {
		return no("RIGHT_REFUSED", forbidden)
	}
	if !g.c.StatePerson { // fetched here, so that a page that leaves before the task stops all
		if _, err := g.nextToken(ctx, c.person, c.token, tasksName, g.c.TasksScope); err != nil {
			return no(err.Error(), taskServiceAway)
		}
	}
	if ctx.Err() != nil || time.Until(end) < keepForTask {
		return no("NO_TIME", taskServiceAway)
	}
	if s.over() { // signed out while the services were asked
		return no("SESSION_ENDED", sessionEnded)
	}
	// From here on a page that goes away stops nothing: a task may exist.
	on, cancel := context.WithDeadline(context.WithoutCancel(ctx), end)
	defer cancel()
	id, state, p, err = g.submit(on, c.person, c.token, c.correlation, taskKey(c.person.OrganizationID, s.person, s.id, key), text)
	if err != nil {
		return no(err.Error(), taskServiceAway)
	}
	if p != nil {
		return no("TASKS_"+p.code, p)
	}
	return id, state, nil
}

// outOfTime is the one end that the gateway makes by itself. The task service
// may be at work, have lost the task, or hold an answer that could not be read:
// nobody here knows. So the reason says only that no end was read, there is no
// operation id, and what the task service says later is not read.
func outOfTime() *snapshot {
	return &snapshot{state: "TASK_STATE_COMPLETED", ending: map[string]any{"word": "NOT_ANSWERED", "reason": "END_NOT_READ_IN_TIME", "retryable": true}}
}

// watch reads the task's snapshot until its end and turns it into frames. At
// limit the question ends here, whatever the task service or the person's token does.
func (g *Gateway) watch(s *session, t *task, correlation string, limit time.Time) {
	defer g.wg.Done()
	last := ""
	for wait := time.Duration(0); ; wait = g.c.PollEvery {
		select {
		case <-g.stop:
			return
		case <-time.After(min(wait, time.Until(limit))):
		}
		s.mu.Lock()
		s.tidy(time.Now())
		closed, person, token := s.closed, s.bearer, s.token
		s.mu.Unlock()
		if closed {
			return
		}
		if !time.Now().Before(limit) {
			g.note(correlation, "no end in time", "taskId", t.id)
			g.take(s, person, t, outOfTime(), correlation)
			return
		}
		if !time.Now().Before(person.Expires) {
			continue // goes on when the person comes back with a new token
		}
		ctx, cancel := context.WithTimeout(context.Background(), min(g.c.CallLimit, time.Until(limit)))
		snap, err := g.look(ctx, person, token, correlation, t.id)
		cancel()
		if err != nil {
			if err.Error() != last { // once for each cause, not at each read
				last = err.Error()
				g.note(correlation, "snapshot not read", "taskId", t.id, "reason", last)
			}
			continue
		}
		if g.take(s, person, t, snap, correlation) {
			if !snap.until.IsZero() && !snap.expired {
				select { // the text leaves memory at its end, also when nobody reads
				case <-g.stop:
				case <-time.After(time.Until(snap.until)):
					s.mu.Lock()
					s.tidy(time.Now())
					s.mu.Unlock()
				}
			}
			return
		}
	}
}

// ended writes the task's one end into the record and says whether it is on the
// disk. Whether an answer's text goes out hangs on that.
func (g *Gateway) ended(s *session, person identity.Person, t *task, snap *snapshot, correlation string) bool {
	e, outcome := entry(record.Ended, person, s.id, correlation), strings.TrimPrefix(snap.state, "TASK_STATE_")
	if w, ok := snap.ending["word"].(string); ok {
		outcome = w
	}
	e.TaskID, e.Outcome = &t.id, &outcome
	if why, ok := snap.ending["reason"].(string); ok {
		e.ReasonCode = &why
	}
	if snap.expired {
		why := "TEXT_EXPIRED"
		e.ReasonCode = &why
	}
	late := e
	if snap.text != "" {
		why := record.NotWritable
		late.ReasonCode = &why
		for _, x := range snap.refs {
			ref, _ := x.(map[string]any)
			place, _ := ref["passage"].(map[string]any)
			source, _ := ref["sourceId"].(string)
			version, _ := ref["documentVersion"].(string)
			from, _ := strict.Whole(place["start"])
			to, _ := strict.Whole(place["end"])
			e.Sources = append(e.Sources, record.Source{SourceID: source, DocumentVersion: version, Passage: record.Place{Start: from, End: to}})
		}
	}
	return g.c.Record.Write(e, late) == nil
}

// take writes what is new into the session and says whether the task has
// ended. An answer's line is on the disk before anybody can read it here; without
// its line the end goes out without its text.
func (g *Gateway) take(s *session, person identity.Person, t *task, snap *snapshot, correlation string) bool {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return true
	}
	written := !taskStates[snap.state] || g.ended(s, person, t, snap, correlation)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return true
	}
	if snap.ending != nil {
		t.ending = snap.ending
		ending := map[string]any{"word": snap.ending["word"], "retryable": snap.ending["retryable"]}
		if r, ok := snap.ending["reason"]; ok {
			ending["reason"] = r
		}
		display := map[string]any{"ending": ending}
		if op, ok := snap.ending["operationId"]; ok {
			display["operationId"] = op
		}
		origin, until := "SYSTEM", time.Time{}
		switch {
		case snap.expired || snap.text != "" && (!written || !time.Now().Before(snap.until)): // the contract has one word for an answer without its text
			display["textExpired"] = true
		case snap.text != "":
			origin, until, display["text"] = "AGENT", snap.until, snap.text
			t.refs = snap.refs // they stay away with the text
		}
		s.add("answer.ended", origin, correlation, t.id, display, t.refs, until)
	}
	if snap.state != t.state {
		t.state = snap.state
		s.add("task.state", "SYSTEM", correlation, t.id, map[string]any{"state": t.state}, nil, time.Time{})
	}
	if t.ended = taskStates[t.state]; !t.ended {
		return false
	}
	s.used = time.Now()
	if s.openTasks() == 0 {
		s.setState("IDLE", correlation)
	}
	g.note(correlation, "task ended", "taskId", t.id, "state", t.state)
	return true
}
