package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"planeon/runtime/internal/identity"
)

// opening is one key of route 1 and the session that it opened.
type opening struct {
	key, id string
	until   time.Time
}

// reply is the first answer to a question's key. done closes when it is known.
type reply struct {
	digest  [32]byte
	done    chan struct{}
	id      string // of the task; "" if nothing was done
	refused bool   // the text was refused
	state   string
}

type frame struct {
	seq   int
	kind  string
	data  []byte
	until time.Time // the end of an answer's text; zero: none
}

type task struct {
	id, state string
	ending    map[string]any // word, reason, retryable, operationId; never a text
	ended     bool
	refs      []any // the answer's sources, for the call for their words; never a word
}

// session is one person's visit. mu guards all that is below it.
type session struct {
	id, person     string
	created, ends  time.Time
	mu             sync.Mutex
	used           time.Time
	state          string
	frames         []frame
	lastSeq, floor int // the oldest frame that is kept is floor
	tasks          []*task
	keys           map[string]*reply
	token          string // the person's newest token, for the reads of a task
	bearer         identity.Person
	streams        int
	writing        map[*http.ResponseController]bool // the streams whose frame is being written
	telling        int                               // of them, those that write the notice
	changed        chan struct{}                     // closed and made anew at each frame
	pending        int                               // tasks on their way to the task service
	closed         bool
	noticeSeq      int
	noticed        bool // the notice has gone out on a stream
	noticeID, dig  string
}

func stamp(t time.Time) string { return t.UTC().Truncate(time.Second).Format(time.RFC3339) }

// add stores a frame. The caller holds mu.
func (s *session) add(kind, origin, correlation, taskID string, display map[string]any, refs []any, until time.Time) {
	s.lastSeq++
	m := map[string]any{"seq": s.lastSeq, "type": kind, "at": stamp(time.Now()), "correlationId": correlation, "lineOrigin": origin, "display": display}
	if taskID != "" {
		m["taskId"] = taskID
	}
	if len(refs) > 0 {
		m["evidenceRefs"] = refs
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(m) // one line: the encoder escapes line ends in texts
	s.frames = append(s.frames, frame{s.lastSeq, kind, bytes.TrimRight(b.Bytes(), "\n"), until})
	if len(s.frames) > 2000 {
		s.drop(s.frames[len(s.frames)-2000].seq)
	}
	s.wake()
}

func (s *session) wake() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// drop forgets every frame before seq. The caller holds mu.
func (s *session) drop(seq int) {
	for len(s.frames) > 0 && s.frames[0].seq < seq {
		s.frames[0] = frame{}
		s.frames = s.frames[1:]
	}
	s.floor = max(s.floor, seq)
}

// tidy lets go of an answer whose time is over, and ends a session. The caller holds mu.
func (s *session) tidy(now time.Time) {
	for i := len(s.frames) - 1; i >= 0; i-- {
		if u := s.frames[i].until; !u.IsZero() && !now.Before(u) {
			s.drop(s.frames[i].seq + 1)
			break
		}
	}
	if !s.closed && (!now.Before(s.ends) || s.openTasks() == 0 && now.Sub(s.used) >= idleAfter) {
		s.end()
	}
}

// end closes the session and tells its streams. The caller holds mu.
func (s *session) end() {
	s.closed, s.state = true, "EXPIRED"
	s.add("session.state", "SYSTEM", newUUID(), "", map[string]any{"state": s.state}, nil, time.Time{})
}

func (s *session) openTasks() int {
	n := s.pending
	for _, t := range s.tasks {
		if !t.ended {
			n++
		}
	}
	return n
}

// forget ends the session at once: what has not gone out yet never does, and a
// frame that is being written is cut off. The caller holds mu.
func (s *session) forget() {
	s.drop(s.lastSeq + 1)
	for out := range s.writing {
		_ = out.SetWriteDeadline(time.Unix(1, 0))
	}
	if !s.closed {
		s.end()
	}
}

// over says whether the session has ended, also while a service was asked.
func (s *session) over() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy(time.Now())
	return s.closed
}

// setState moves between ACTIVE and IDLE. The caller holds mu.
func (s *session) setState(state, correlation string) {
	if s.state != state && !s.closed {
		s.state = state
		s.add("session.state", "SYSTEM", correlation, "", map[string]any{"state": state}, nil, time.Time{})
	}
}

func (s *session) view() map[string]any {
	tasks := []any{}
	for _, t := range s.tasks {
		m := map[string]any{"taskId": t.id, "state": t.state}
		if t.ending != nil {
			if op, ok := t.ending["operationId"]; ok {
				m["operationId"] = op
			}
			e := map[string]any{}
			for _, k := range []string{"word", "reason", "retryable"} {
				if v, ok := t.ending[k]; ok {
					e[k] = v
				}
			}
			m["ending"] = e
		}
		tasks = append(tasks, m)
	}
	var delivered any // null until the notice has gone out
	if s.noticed {
		delivered = s.noticeSeq + 1
	}
	return map[string]any{"sessionId": s.id, "state": s.state, "createdAt": stamp(s.created), "expiresAt": stamp(s.ends),
		"replayWindowSeconds": int(replayWindow / time.Second), "lastSeq": s.lastSeq, "tasks": tasks,
		"notice": map[string]any{"id": s.noticeID, "digest": s.dig, "deliveredBeforeSeq": delivered}}
}

// tidyUp sweeps once a minute, not at each request: a sweep walks through what
// everybody has. The caller holds g.mu.
func (g *Gateway) tidyUp(now time.Time) {
	if now.Sub(g.swept) >= time.Minute {
		g.swept = now
		g.sweep(now)
	}
}

// sweep forgets sessions that ended an hour ago, and old keys. The caller holds g.mu.
func (g *Gateway) sweep(now time.Time) {
	for id, s := range g.sessions {
		s.mu.Lock()
		s.tidy(now)
		gone := s.closed && now.Sub(s.lastUse()) >= replayWindow && s.pending == 0 // a task that never ended holds nothing
		s.mu.Unlock()
		if gone {
			delete(g.sessions, id)
		}
	}
	for person, times := range g.asked {
		if now.Sub(times[len(times)-1]) >= time.Minute {
			delete(g.asked, person)
		}
	}
	for person, keys := range g.opened {
		if keys = fresh(keys, now); len(keys) == 0 {
			delete(g.opened, person)
		} else {
			g.opened[person] = keys
		}
	}
}

// fresh leaves out the keys whose time is over: they stand first.
func fresh(keys []opening, now time.Time) []opening {
	for len(keys) > 0 && !now.Before(keys[0].until) {
		keys = keys[1:]
	}
	return keys
}

func (s *session) lastUse() time.Time {
	if s.used.Add(idleAfter).Before(s.ends) {
		return s.used.Add(idleAfter)
	}
	return s.ends
}

// spare says whether the session may end for a new one: it has no open task, or
// nobody used it for so long that its task may be lost. The caller holds mu.
func (s *session) spare() bool { return s.openTasks() == 0 || time.Since(s.used) >= idleAfter }

// makeRoom lets a person open one more session: with maxSessions open, the spare
// one that was unused for longest ends. It says no only if none is spare. The
// ended one is forgotten at once. The caller holds g.mu.
func (g *Gateway) makeRoom(person string) bool {
	for {
		open, oldest, used := 0, (*session)(nil), time.Time{}
		for _, s := range g.sessions {
			if s.person != person {
				continue
			}
			s.mu.Lock()
			s.tidy(time.Now())
			if !s.closed {
				open++
				if s.spare() && (oldest == nil || s.used.Before(used)) {
					oldest, used = s, s.used
				}
			}
			s.mu.Unlock()
		}
		if open < maxSessions {
			return true
		}
		if oldest == nil {
			return false
		}
		oldest.mu.Lock()
		if oldest.spare() { // else a question came in just now: look again
			oldest.forget()
			delete(g.sessions, oldest.id)
		}
		oldest.mu.Unlock()
	}
}

func (c *call) openSession() {
	route, p := c.body("routeId")
	if p == nil && route != c.g.c.RouteID {
		p = invalid
	}
	key, kp := c.key()
	if p == nil {
		p = kp
	}
	if p != nil {
		c.fail(p)
		return
	}
	person, now := c.person.ShortID(), time.Now()
	g := c.g
	g.mu.Lock()
	g.tidyUp(now)
	keys := fresh(g.opened[person], now)
	for _, o := range keys { // one body alone is allowed, so the same key is the same request
		if o.key == key {
			s := g.sessions[o.id]
			g.mu.Unlock()
			if s == nil {
				c.fail(notFound)
			} else {
				c.answerSession(s, 201)
			}
			return
		}
	}
	if len(keys) >= maxKeys || !g.makeRoom(person) {
		g.mu.Unlock()
		c.fail(rateLimited)
		return
	}
	s := &session{id: randomID("session"), person: person, created: now, ends: now.Add(maxSession), used: now, token: c.token, bearer: c.person, state: "CREATED", floor: 1,
		keys: map[string]*reply{}, writing: map[*http.ResponseController]bool{}, changed: make(chan struct{}), noticeID: g.c.NoticeID, dig: g.c.NoticeDigest}
	s.add("session.state", "SYSTEM", c.correlation, "", map[string]any{"state": s.state}, nil, time.Time{})
	s.add("notice.delivered", "SYSTEM", c.correlation, "", map[string]any{"id": s.noticeID, "digest": s.dig}, nil, time.Time{})
	s.noticeSeq = s.lastSeq
	g.sessions[s.id] = s
	g.opened[person] = append(keys, opening{key, s.id, now.Add(keepKeys)})
	g.mu.Unlock()
	g.note(c.correlation, "session opened", "sessionId", s.id)
	c.answerSession(s, 201)
}

func (c *call) answerSession(s *session, status int) {
	s.mu.Lock()
	s.tidy(time.Now())
	v := s.view()
	s.mu.Unlock()
	writeJSON(c.w, status, v)
}

// withSession finds a session of this person; another's looks like none.
func (c *call) withSession(id string, then func(*call, *session)) {
	c.g.mu.Lock()
	c.g.tidyUp(time.Now())
	s := c.g.sessions[id]
	c.g.mu.Unlock()
	if s == nil || s.person != c.person.ShortID() {
		c.fail(notFound)
		return
	}
	s.mu.Lock()
	s.tidy(time.Now())
	if !s.closed { // looking at an ended session doesn't keep it
		s.used = time.Now()
	}
	if c.person.Expires.After(s.bearer.Expires) {
		s.token, s.bearer = c.token, c.person
	}
	s.mu.Unlock()
	then(c, s)
}

func (c *call) showSession(s *session) { c.answerSession(s, 200) }

// closeSession is for the sign-out: the session, its texts and its streams end
// at once. A task that is still open goes on at the task service, unread.
func (c *call) closeSession(s *session) {
	c.g.mu.Lock()
	delete(c.g.sessions, s.id)
	c.g.mu.Unlock()
	s.mu.Lock()
	s.forget()
	s.mu.Unlock()
	c.g.note(c.correlation, "session ended by its person", "sessionId", s.id)
	c.w.WriteHeader(204)
}

// next gives the first frame after n that may be sent now. One at a time, so
// that a text's end and a sign-out count for each frame anew.
func (s *session) next(n int) (f *frame, gone, closed bool, wait <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tidy(time.Now())
	if n+1 < s.floor {
		return nil, true, s.closed, s.changed
	}
	for _, x := range s.frames {
		if x.seq > n {
			return &x, false, s.closed, s.changed
		}
	}
	return nil, false, s.closed, s.changed
}

// send writes a frame to a page and says whether all of it went out. Only then
// does the notice count, and a sign-out cuts it off.
func (s *session) send(w http.ResponseWriter, out *http.ResponseController, f *frame) bool {
	// A text is never written after its end, not even its last bytes.
	limit, notice := time.Now().Add(writeLimit), f.seq == s.noticeSeq
	if !f.until.IsZero() && f.until.Before(limit) {
		limit = f.until
	}
	s.mu.Lock()
	// The limit is set under the lock, so that it never replaces the one of a sign-out.
	if f.seq < s.floor || !time.Now().Before(limit) || out.SetWriteDeadline(limit) != nil {
		s.mu.Unlock()
		return false
	}
	s.writing[out] = true
	if notice {
		s.telling++
	}
	s.mu.Unlock()
	_, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", f.seq, f.kind, f.data)
	if err == nil {
		err = out.Flush()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.writing, out)
	if notice {
		s.telling--
		s.noticed = s.noticed || err == nil
		s.wake() // a question may wait for this
	}
	return err == nil
}

func (c *call) stream(s *session) {
	s.mu.Lock()
	s.tidy(time.Now())
	n, last, closed := s.floor-1, s.lastSeq, s.closed
	s.mu.Unlock()
	if h := c.r.Header.Values("Last-Event-ID"); len(h) > 0 {
		v, err := strconv.Atoi(h[0])
		if len(h) != 1 || !seqForm.MatchString(h[0]) || err != nil || v > last {
			c.fail(invalid)
			return
		}
		if n = v; closed && n == last {
			c.w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	s.mu.Lock()
	gone := n+1 < s.floor
	s.mu.Unlock()
	if gone {
		c.fail(&problem{status: 410, code: "FRAMES_GONE", extra: map[string]any{"session": base + "/" + s.id, "lastSeq": last}})
		return
	}
	s.mu.Lock()
	many := s.streams >= maxStreams
	if !many {
		s.streams++
	}
	s.mu.Unlock()
	if many {
		c.fail(rateLimited)
		return
	}
	defer func() { s.mu.Lock(); s.streams--; s.mu.Unlock() }()
	out := http.NewResponseController(c.w)
	// The server's limit for reading needs no lifting: net/http ends it itself before it waits for the page to go away.
	_ = out.SetWriteDeadline(time.Now().Add(writeLimit))
	c.w.Header().Set("Content-Type", "text/event-stream")
	c.w.WriteHeader(200)
	if out.Flush() != nil {
		return
	}
	beat := time.NewTicker(c.g.c.Heartbeat)
	defer beat.Stop()
	end := time.NewTimer(time.Until(c.person.Expires))
	defer end.Stop()
	for {
		f, gone, closed, changed := s.next(n)
		if gone {
			return
		}
		if f != nil {
			if !s.send(c.w, out, f) {
				return
			}
			n = f.seq
			continue
		}
		if closed {
			return
		}
		select {
		case <-changed:
		case <-beat.C:
			_ = out.SetWriteDeadline(time.Now().Add(writeLimit))
			if _, err := fmt.Fprint(c.w, ": still here\n\n"); err != nil || out.Flush() != nil {
				return
			}
		case <-end.C:
			return
		case <-c.r.Context().Done():
			return
		case <-c.g.stop:
			return
		}
	}
}
