package gateway

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"planeon/runtime/internal/identity"
	"planeon/runtime/internal/record"
	"planeon/runtime/internal/testnet"
	"planeon/runtime/internal/testsignin"
)

const (
	route    = "answer.general"
	question = "MARKED-QUESTION how many days of leave do I have?"
	answer   = "MARKED-ANSWER You have 25 days of leave."
	passage  = "MARKED-PASSAGE Employees have 25 days of leave é <a>.\n"
	back     = "http://127.0.0.1:1/signin/return"
)

type m = map[string]any

// No test of this package needs a port.
func TestMain(tests *testing.M) {
	testnet.Use()
	os.Exit(tests.Run())
}

// syncBuffer is a log that the test reads while the gateway writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// rig is the gateway between a test sign-in service and two stand-ins.
type rig struct {
	t        *testing.T
	reg      *identity.Registry
	signin   *httptest.Server
	gw       *httptest.Server
	log      *syncBuffer
	mu       sync.Mutex
	allowed  map[string]bool // short id -> may ask
	policy   func(w http.ResponseWriter, body []byte, person string) bool
	asked    int
	tasks    map[string]string // task key -> taskId
	bodies   map[string]string // task key -> body
	posts    int
	snapshot func(taskID string) m
	pageTok  map[string]bool
	resolve  func(w http.ResponseWriter) bool
	resolved int
	refuse   bool // orchestration-api refuses each text
	stated   bool
	faults   []string

	recordFile string
	pace       int // the gateway's own, before the tests lift it
}

func (r *rig) fault(f string, a ...any) { r.faults = append(r.faults, fmt.Sprintf(f, a...)) }

// newRig states the person to orchestration-api, as the settings of the first release do.
func newRig(t *testing.T, change func(*Config)) *rig {
	t.Helper()
	return newRigWith(t, change, func(*testsignin.Options) {})
}

func signInOptions() testsignin.Options {
	return testsignin.Options{
		Issuer: "https://127.0.0.1:1/tenant", OrganizationID: "tenant.a", TenantClaim: "org", TenantValue: "a",
		ClientID: "console", RedirectURIs: []string{back},
		Audiences:    map[string]string{"experience-gateway": "aud-gw", "orchestration-api": "aud-orch", "policy-decision": "aud-policy"},
		FirstService: "experience-gateway", ExchangeClientID: "gw", ExchangeSecret: "secret",
		Scopes:   map[string]string{"tasks": "orchestration-api", "policy": "policy-decision"},
		People:   []testsignin.Person{{Subject: "person-ada", Name: "Ada"}, {Subject: "person-bob", Name: "Bob"}},
		Lifetime: 5 * time.Minute, Now: time.Now}
}

func newRigWith(t *testing.T, change func(*Config), signIn func(*testsignin.Options)) *rig {
	t.Helper()
	r := &rig{t: t, log: &syncBuffer{}, allowed: map[string]bool{}, tasks: map[string]string{}, bodies: map[string]string{}, pageTok: map[string]bool{}}
	o := signInOptions()
	signIn(&o)
	s, err := testsignin.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if r.reg, err = identity.LoadRegistry(s.RegistryJSON()); err != nil {
		t.Fatal(err)
	}
	r.signin = testnet.NewServer(s)
	policy := testnet.NewServer(http.HandlerFunc(r.servePolicy))
	tasks := testnet.NewServer(http.HandlerFunc(r.serveTasks))
	knowledge := testnet.NewServer(http.HandlerFunc(r.serveKnowledge))
	c := Config{PassagesURL: knowledge.URL, PassagesKey: func() (string, error) { return "reader-token", nil }, Registry: r.reg, RouteID: route, PolicyURL: policy.URL, TasksURL: tasks.URL, TokenURL: r.signin.URL + "/token",
		ExchangeClientID: "gw", TasksScope: "tasks", PolicyScope: "policy", ExchangeSecret: func() (string, error) { return "secret", nil },
		TasksCallerKey: func() (string, error) { return "workload-token", nil }, StatePerson: true,
		NoticeID: "notice.test", NoticeDigest: "sha256:" + strings.Repeat("0", 64),
		PollEvery: 10 * time.Millisecond, Heartbeat: 50 * time.Millisecond, CallLimit: 2 * time.Second, AnswerLimit: time.Minute,
		Log: slog.New(slog.NewJSONHandler(r.log, nil))}
	if change != nil {
		change(&c)
	}
	r.stated = c.StatePerson
	r.recordFile = filepath.Join(t.TempDir(), "questions")
	questions, err := record.Open(r.recordFile, c.Log)
	if err != nil {
		t.Fatal(err)
	}
	c.Record = questions
	g, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	r.pace, g.pace = g.pace, 1000
	testnet.Through(g.client, g.signIn)
	// The program's server has such limits too; a stream has to outlive them.
	r.gw = testnet.NewUnstartedServer(g)
	r.gw.Config.ReadTimeout, r.gw.Config.WriteTimeout = 300*time.Millisecond, 1500*time.Millisecond
	r.gw.Start()
	t.Cleanup(func() {
		g.Close()
		r.gw.CloseClientConnections()
		for _, x := range []*httptest.Server{r.gw, r.signin, policy, tasks, knowledge} {
			x.Close()
		}
		questions.Close()
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, f := range r.faults {
			t.Error("a neighbour saw: " + f)
		}
	})
	return r
}

func (r *rig) neighbourHeaders(q *http.Request, who string) {
	if got := q.Header.Values("Planeon-Workload-Token"); who == "tasks" && (len(got) != 1 || got[0] != "workload-token") || who != "tasks" && len(got) != 0 {
		r.fault("%s: caller key %d times", who, len(got))
	}
	if len(q.Header.Values("X-Correlation-Id")) != 1 || q.Header.Get("Planeon-Time-Left-Ms") == "" {
		r.fault("%s: correlation id or time left is missing", who)
	}
}

// servePolicy plays policy-decision.
func (r *rig) servePolicy(w http.ResponseWriter, q *http.Request) {
	body, _ := io.ReadAll(q.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked++
	r.neighbourHeaders(q, "policy")
	tok := strings.TrimPrefix(q.Header.Get("Authorization"), "Bearer ")
	who, err := r.reg.Check(tok, "policy-decision", time.Now())
	person := who.Subject
	want := `{"action":"task:submit","attributes":{},"mutation":true,"resource":{"id":"answer.general","kind":"runtime.route"}}`
	if q.URL.Path != "/trust/v1/policy:decide" || err != nil || r.pageTok[tok] || q.Header.Get("Planeon-Asked-By") != "" || string(body) != want {
		r.fault("policy: %s, token %v, the page's own %t, body %s", q.URL.Path, err, r.pageTok[tok], body)
	}
	if r.policy != nil && r.policy(w, body, person) {
		return
	}
	writePolicy(w, person, body, r.allowed[who.ShortID()])
}

func writePolicy(w http.ResponseWriter, person string, body []byte, allowed bool) {
	_ = json.NewEncoder(w).Encode(policyReply(person, body, allowed, time.Now()))
}

// policyReply has the form of a policy-decision-response.
func policyReply(person string, body []byte, allowed bool, at time.Time) m {
	d := sha256.Sum256(body)
	var reason any = "DEFAULT_DENY"
	if allowed {
		reason = nil
	}
	return m{"schemaVersion": "harness.planeon.ai/policy-decision/v1alpha1", "decisionId": "decision." + strings.Repeat("d", 32),
		"organizationId": "tenant.a", "subjectId": person, "requestDigest": "sha256:" + hex.EncodeToString(d[:]),
		"policyDigest": "sha256:" + strings.Repeat("e", 64), "allowed": allowed, "reasonCode": reason, "obligations": []any{},
		"evaluatedAt": stamp(at), "expiresAt": stamp(at.Add(time.Second))}
}

// serveTasks plays orchestration-api.
func (r *rig) serveTasks(w http.ResponseWriter, q *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.neighbourHeaders(q, "tasks")
	w.Header().Set("Content-Type", "application/json")
	if q.Method == "GET" {
		r.whoAsks(q)
		_ = json.NewEncoder(w).Encode(r.snapshot(strings.TrimPrefix(q.URL.Path, "/runtime/v1/tasks/")))
		return
	}
	r.posts++
	r.whoAsks(q)
	if q.URL.Path != "/runtime/v1/tasks" {
		r.fault("tasks POST: path")
	}
	if r.refuse {
		w.WriteHeader(422)
		return
	}
	body, _ := io.ReadAll(q.Body)
	key := q.Header.Get("Idempotency-Key")
	if id, ok := r.tasks[key]; ok && r.bodies[key] == string(body) {
		w.WriteHeader(202)
		_ = json.NewEncoder(w).Encode(m{"taskId": id, "state": "TASK_STATE_SUBMITTED"})
		return
	}
	id := fmt.Sprintf("task.%d", len(r.tasks)+1)
	r.tasks[key], r.bodies[key] = id, string(body)
	w.WriteHeader(202)
	_ = json.NewEncoder(w).Encode(m{"taskId": id, "state": "TASK_STATE_SUBMITTED"})
}

// whoAsks: either the statement alone, or an exchanged token alone.
func (r *rig) whoAsks(q *http.Request) {
	tok, stated := q.Header.Get("Authorization"), q.Header.Get("Planeon-Asked-By")
	if r.stated {
		if _, known := r.allowed[stated]; !known || tok != "" {
			r.fault("tasks: the statement names nobody known, or a token stands beside it")
		}
		return
	}
	tok = strings.TrimPrefix(tok, "Bearer ")
	if _, err := r.reg.Check(tok, "orchestration-api", time.Now()); err != nil || r.pageTok[tok] || stated != "" {
		r.fault("tasks: token %v, the page's own %t, statement %t", err, r.pageTok[tok], stated != "")
	}
}

// serveKnowledge plays the knowledge service's passages:resolve.
func (r *rig) serveKnowledge(w http.ResponseWriter, q *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resolved++
	body, _ := io.ReadAll(q.Body)
	a := answered("x", 0, 1)["ending"].(m)["references"].([]any)[0].(m)["reference"]
	want, _ := json.Marshal(m{"schemaVersion": "harness.planeon.ai/resolve-request/v1alpha1", "references": []any{a}})
	_, known := r.allowed[q.Header.Get("Planeon-Asked-By")]
	if key := q.Header.Values("Planeon-Workload-Token"); q.Method != "POST" || q.URL.Path != "/knowledge/v1/passages:resolve" || len(key) != 1 || key[0] != "reader-token" ||
		!known || q.Header.Get("Authorization") != "" || q.Header.Get("Content-Type") != "application/json" || string(body) != string(want) {
		r.fault("knowledge: %s %s, person known %t, body %s", q.Method, q.URL.Path, known, body)
	}
	if r.resolve != nil && r.resolve(w) {
		return
	}
	_ = json.NewEncoder(w).Encode(m{"results": []any{m{"state": "CURRENT", "newerVersionAccepted": false, "text": passage}}})
}

func answered(id string, sinceCheck int64, showFor int) m {
	at := time.Now().UnixMilli()
	return m{"taskId": id, "state": "TASK_STATE_COMPLETED", "version": 3, "snapshotAt": at, "cancelRequested": false,
		"ending": m{"word": "ANSWERED", "operationId": "0a1b2c3d-0001-4000-8000-000000000000", "retryable": false,
			"lastCheckRequestedAt": at - sinceCheck, "showForSeconds": showFor, "text": answer,
			"references": []any{m{"text": passage, "reference": m{"sourceId": "00000001-0001-4000-8000-000000000000", "documentVersion": "sha256:" + strings.Repeat("b", 64),
				"passage": m{"start": 7, "end": 7 + len(passage)}, "passageDigest": fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(passage)))}}}}}
}

// signIn goes the whole way: page, person, code, token.
func (r *rig) signIn(person string) string { r.t.Helper(); return r.signInAt(r.signin.URL, person) }

func (r *rig) signInAt(service, person string) string {
	r.t.Helper()
	verifier := strings.Repeat("v", 43)
	d := sha256.Sum256([]byte(verifier))
	f := url.Values{"response_type": {"code"}, "client_id": {"console"}, "state": {"st"}, "redirect_uri": {back}, "person": {person},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(d[:])}, "code_challenge_method": {"S256"}}
	c := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.PostForm(service+"/authorize", f)
	if err != nil {
		r.t.Fatal(err)
	}
	res.Body.Close()
	u, _ := url.Parse(res.Header.Get("Location"))
	res, err = c.PostForm(service+"/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"console"},
		"code": {u.Query().Get("code")}, "redirect_uri": {back}, "code_verifier": {verifier}})
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	var out struct {
		Token string `json:"access_token"`
	}
	if json.NewDecoder(res.Body).Decode(&out) != nil || out.Token == "" {
		r.t.Fatal("no token")
	}
	r.mu.Lock()
	r.pageTok[out.Token] = true
	r.mu.Unlock()
	return out.Token
}

func (r *rig) allow(tok string, yes bool) {
	p, err := r.reg.Check(tok, "experience-gateway", time.Now())
	if err != nil {
		r.t.Fatal(err)
	}
	r.mu.Lock()
	r.allowed[p.ShortID()] = yes
	r.mu.Unlock()
}

func (r *rig) call(method, path, tok, key, body string) (int, m, string) {
	r.t.Helper()
	q, _ := http.NewRequest(method, r.gw.URL+path, strings.NewReader(body))
	if tok != "" {
		q.Header.Set("Authorization", "Bearer "+tok)
	}
	if key != "" {
		q.Header.Set("Idempotency-Key", key)
	}
	if body != "" {
		q.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(q)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	var out m
	_ = json.Unmarshal(b, &out)
	return res.StatusCode, out, string(b)
}

func (r *rig) open(tok string) string {
	r.t.Helper()
	st, out, raw := r.call("POST", "/experience/v1/sessions", tok, "open-session-key-1", `{"routeId":"`+route+`"}`)
	id, _ := out["sessionId"].(string)
	if st != 201 || id == "" {
		r.t.Fatalf("open: %d %s", st, raw)
	}
	r.read(id, tok, "", "notice.delivered") // as the page does: nobody asks before it
	return id
}

func ask(text string) string { b, _ := json.Marshal(m{"text": text}); return string(b) }

type seen struct {
	id, event string
	data      m
}

// read takes frames until one of type last, or until the stream ends.
func (r *rig) read(session, tok, after, last string) (int, []seen) {
	r.t.Helper()
	q, _ := http.NewRequest("GET", r.gw.URL+"/experience/v1/sessions/"+session+"/events", nil)
	q.Header.Set("Authorization", "Bearer "+tok)
	if after != "" {
		q.Header.Set("Last-Event-ID", after)
	}
	c := http.Client{Timeout: 5 * time.Second}
	res, err := c.Do(q)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	var out []seen
	var f seen
	sc := bufio.NewScanner(res.Body)
	for res.StatusCode == 200 && sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), ": ")
		switch k {
		case "id":
			f.id = v
		case "event":
			f.event = v
		case "data":
			_ = json.Unmarshal([]byte(v), &f.data)
		case "":
			if f.event != "" {
				out = append(out, f)
				if f.event == last {
					return 200, out
				}
			}
			f = seen{}
		}
	}
	return res.StatusCode, out
}

func (r *rig) counts() (asked, posts int) { r.mu.Lock(); defer r.mu.Unlock(); return r.asked, r.posts }

func TestOneQuestionOneAnswerWithItsSource(t *testing.T) {
	t.Run("the person is stated", func(t *testing.T) { oneQuestion(t, newRig(t, nil)) })
	t.Run("the person's exchanged token", func(t *testing.T) {
		oneQuestion(t, newRig(t, func(c *Config) { c.StatePerson = false }))
	})
}

func oneQuestion(t *testing.T, r *rig) {
	reads := 0
	r.snapshot = func(id string) m {
		if reads++; reads < 3 {
			return m{"taskId": id, "state": "TASK_STATE_WORKING", "version": 2, "snapshotAt": time.Now().UnixMilli(), "cancelRequested": false}
		}
		return answered(id, 100, 30)
	}
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	s := r.open(tok)
	st, out, raw := r.call("POST", "/experience/v1/sessions/"+s+"/tasks", tok, "question-key-0001", ask(question))
	if st != 202 || out["taskId"] != "task.1" || out["state"] != "TASK_STATE_SUBMITTED" || len(out) != 2 {
		t.Fatalf("ask: %d %s", st, raw)
	}
	st, frames := r.read(s, tok, "", "answer.ended")
	if st != 200 || len(frames) < 4 {
		t.Fatalf("stream: %d, %d frames", st, len(frames))
	}
	for i, f := range frames {
		if f.id != fmt.Sprint(i+1) || f.data["seq"] != float64(i+1) || f.data["type"] != f.event {
			t.Errorf("frame %d: id %s, %v", i+1, f.id, f.data)
		}
		if i < len(frames)-1 && strings.Contains(fmt.Sprint(f.data), "MARKED") {
			t.Errorf("a text before answer.ended: %v", f.data)
		}
	}
	if frames[0].event != "session.state" || frames[1].event != "notice.delivered" {
		t.Errorf("first frames: %s, %s", frames[0].event, frames[1].event)
	}
	end := frames[len(frames)-1].data
	d, _ := end["display"].(m)
	refs, _ := end["evidenceRefs"].([]any)
	if d["text"] != answer || d["operationId"] != "0a1b2c3d-0001-4000-8000-000000000000" || len(refs) != 1 || len(refs[0].(m)) != 4 ||
		refs[0].(m)["sourceId"] != "00000001-0001-4000-8000-000000000000" || strings.Contains(fmt.Sprint(d), "MARKED-PASSAGE") ||
		end["lineOrigin"] != "AGENT" || end["taskId"] != "task.1" {
		t.Fatalf("answer.ended: %v", end)
	}
	if strings.Contains(fmt.Sprint(end), "showForSeconds") || strings.Contains(fmt.Sprint(end), "lastCheck") {
		t.Error("the frame tells the numbers of the last check")
	}
	st, out, _ = r.call("GET", "/experience/v1/sessions/"+s, tok, "", "")
	ts, _ := out["tasks"].([]any)
	if st != 200 || len(ts) != 1 || strings.Contains(fmt.Sprint(out), "MARKED") {
		t.Fatalf("session: %d %v", st, out)
	}
	if e, _ := ts[0].(m)["ending"].(m); e["word"] != "ANSWERED" {
		t.Errorf("the session's task has no ending: %v", ts[0])
	}
	if l := r.log.String(); strings.Contains(l, "MARKED") || strings.Contains(l, tok) || strings.Contains(l, "person-ada") || strings.Contains(l, "secret") {
		t.Error("the log holds a text, a token or a person")
	}
}

func TestWithoutTheRight(t *testing.T) {
	r := newRig(t, nil)
	tok := r.signIn("person-bob")
	s := r.open(tok)
	st, out, raw := r.call("POST", "/experience/v1/sessions/"+s+"/tasks", tok, "question-key-0001", ask(question))
	if st != 403 || out["code"] != "FORBIDDEN" || out["retryable"] != false || len(out) != 3 {
		t.Fatalf("%d %s", st, raw)
	}
	if asked, posts := r.counts(); asked != 1 || posts != 0 {
		t.Fatalf("asked %d, tasks %d", asked, posts)
	}
	_, out, _ = r.call("GET", "/experience/v1/sessions/"+s, tok, "", "")
	if out["lastSeq"] != float64(2) || len(out["tasks"].([]any)) != 0 {
		t.Errorf("the refusal left something: %v", out)
	}
}

func TestWhoIsNotSignedIn(t *testing.T) {
	r := newRig(t, nil)
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	s := r.open(tok)
	parts := strings.Split(tok, ".")
	first := ""
	for name, h := range map[string][]string{
		"none": nil, "twice": {"Bearer " + tok, "Bearer " + tok}, "nonsense": {"Bearer x"}, "small letters": {"bearer " + tok},
		"signature": {"Bearer " + parts[0] + "." + parts[1] + "." + strings.Repeat("A", 342)}, "basic": {"Basic " + tok},
	} {
		for _, path := range []string{"POST /experience/v1/sessions", "GET /experience/v1/sessions/" + s, "GET /experience/v1/sessions/" + s + "/events", "POST /experience/v1/sessions/" + s + "/tasks"} {
			method, p, _ := strings.Cut(path, " ")
			q, _ := http.NewRequest(method, r.gw.URL+p, strings.NewReader("not even JSON"))
			q.Header["Authorization"] = h
			res, err := http.DefaultClient.Do(q)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			var out m
			_ = json.Unmarshal(b, &out)
			got := strings.ReplaceAll(string(b), fmt.Sprint(out["correlationId"]), "N")
			if first == "" {
				first = got
			}
			if res.StatusCode != 401 || out["code"] != "UNAUTHENTICATED" || got != first || !res.Close { // the connection ends with it
				t.Errorf("%s, %s: %d %s", name, path, res.StatusCode, b)
			}
		}
	}
	if asked, posts := r.counts(); asked+posts != 0 {
		t.Error("somebody behind was asked")
	}
}

func TestAnotherPersonsSession(t *testing.T) {
	r := newRig(t, nil)
	ada, bob := r.signIn("person-ada"), r.signIn("person-bob")
	r.allow(bob, true)
	s := r.open(ada)
	for _, p := range []string{"GET ", "GET /events", "POST /tasks"} {
		method, tail, _ := strings.Cut(p, " ")
		var got [2]string
		for i, id := range []string{s, "session.0123456789abcdef0123456789abcdef"} {
			st, out, raw := r.call(method, "/experience/v1/sessions/"+id+tail, bob, "question-key-0001", map[bool]string{true: ask(question)}[method == "POST"])
			if st != 404 || out["code"] != "NOT_FOUND" {
				t.Errorf("%s: %d %s", p, st, raw)
			}
			got[i] = strings.ReplaceAll(raw, fmt.Sprint(out["correlationId"]), "N")
		}
		if got[0] != got[1] {
			t.Errorf("%s: another person's session can be told from none", p)
		}
	}
	if _, posts := r.counts(); posts != 0 {
		t.Error("a task was made")
	}
}

func TestTheSameKey(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = func(id string) m {
		return m{"taskId": id, "state": "TASK_STATE_WORKING", "version": 2, "snapshotAt": time.Now().UnixMilli(), "cancelRequested": false}
	}
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	s := r.open(tok)
	if again := r.open(tok); again != s {
		t.Error("the same key opened a second session")
	}
	path := "/experience/v1/sessions/" + s + "/tasks"
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if st, out, raw := r.call("POST", path, tok, "question-key-0001", ask(question)); st != 202 || out["taskId"] != "task.1" {
				t.Errorf("%d %s", st, raw)
			}
		}()
	}
	wg.Wait()
	if st, out, _ := r.call("POST", path, tok, "question-key-0001", ask("another")); st != 409 || out["code"] != "IDEMPOTENCY_CONFLICT" {
		t.Errorf("another text: %d %v", st, out)
	}
	r.allow(tok, false)
	if st, _, raw := r.call("POST", path, tok, "question-key-0001", ask(question)); st != 403 || strings.Contains(raw, "task.1") {
		t.Errorf("after the right was taken away: %d %s", st, raw)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.tasks) != 1 {
		t.Errorf("%d tasks", len(r.tasks))
	}
}

func TestPolicyIsNotBelieved(t *testing.T) {
	r := newRig(t, func(c *Config) { c.CallLimit = 1200 * time.Millisecond })
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	s := r.open(tok)
	n := 0
	for name, f := range map[string]func(w http.ResponseWriter, body []byte, person string) bool{
		"another person": func(w http.ResponseWriter, b []byte, p string) bool {
			writePolicy(w, "person-bob", b, true)
			return true
		},
		"another question": func(w http.ResponseWriter, b []byte, p string) bool {
			writePolicy(w, p, append(b, ' '), true)
			return true
		},
		"no allowed": func(w http.ResponseWriter, b []byte, p string) bool {
			_, _ = io.WriteString(w, `{"subjectId":"`+p+`"}`)
			return true
		},
		"allowed is a text": func(w http.ResponseWriter, b []byte, p string) bool {
			d := sha256.Sum256(b)
			_, _ = fmt.Fprintf(w, `{"subjectId":%q,"requestDigest":"sha256:%x","allowed":"true"}`, p, d)
			return true
		},
		"nonsense": func(w http.ResponseWriter, b []byte, p string) bool { _, _ = io.WriteString(w, "yes"); return true },
		"401":      func(w http.ResponseWriter, b []byte, p string) bool { w.WriteHeader(401); return true },
		"500 yes": func(w http.ResponseWriter, b []byte, p string) bool {
			w.WriteHeader(500)
			writePolicy(w, p, b, true)
			return true
		},
		"redirect": func(w http.ResponseWriter, b []byte, p string) bool {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(307)
			return true
		},
		"silence": func(w http.ResponseWriter, b []byte, p string) bool { time.Sleep(1500 * time.Millisecond); return true },
	} {
		r.mu.Lock()
		r.policy = f
		r.mu.Unlock()
		n++
		st, out, raw := r.call("POST", "/experience/v1/sessions/"+s+"/tasks", tok, fmt.Sprintf("question-key-%04d", n), ask(question))
		if st != 503 || out["code"] != "TASK_SERVICE_UNAVAILABLE" || out["retryable"] != true {
			t.Errorf("%s: %d %s", name, st, raw)
		}
	}
	if _, posts := r.counts(); posts != 0 {
		t.Error("a task was made without a yes")
	}
}

// exchangeAt gets a person's token for the next service, as the gateway does.
func exchangeAt(t *testing.T, service, tok, scope string) string {
	t.Helper()
	f := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {tok},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "scope": {scope}}
	q, _ := http.NewRequest("POST", service+"/token", strings.NewReader(f.Encode()))
	q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	q.SetBasicAuth("gw", "secret")
	res, err := http.DefaultClient.Do(q)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out m
	_ = json.NewDecoder(res.Body).Decode(&out)
	next, _ := out["access_token"].(string)
	if next == "" {
		t.Fatalf("no exchanged token: %v", out)
	}
	return next
}

func TestExchangeGivesAnotherPerson(t *testing.T) {
	var bobs string
	liar := testnet.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		_ = json.NewEncoder(w).Encode(m{"access_token": bobs, "token_type": "Bearer", "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"})
	}))
	defer liar.Close()
	r := newRig(t, func(c *Config) { c.TokenURL, c.StatePerson = liar.URL, false })
	bobs = exchangeAt(t, r.signin.URL, r.signIn("person-bob"), "tasks")
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	s := r.open(tok)
	if st, _, raw := r.call("POST", "/experience/v1/sessions/"+s+"/tasks", tok, "question-key-0001", ask(question)); st != 503 {
		t.Errorf("%d %s", st, raw)
	}
	if _, posts := r.counts(); posts != 0 {
		t.Error("a task was made in another person's name")
	}
}

// padded is a right question with blanks up to size bytes.
func padded(size int) string { return `{"text":"x"` + strings.Repeat(" ", size-12) + "}" }

func TestBodies(t *testing.T) {
	longest := `{"text":"` + strings.Repeat(`\ud83d\ude00`, maxQuestion) + `"}` // no right question needs more bytes
	r := newRig(t, nil)
	r.snapshot = func(id string) m {
		return m{"taskId": id, "state": "TASK_STATE_FAILED", "version": 2, "snapshotAt": 1, "cancelRequested": false}
	}
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	s := r.open(tok)
	for i, c := range []struct {
		body string
		st   int
		code string
	}{
		{ask(""), 400, "INVALID_REQUEST"}, {ask("x"), 202, ""}, {ask(strings.Repeat("é", 2000)), 202, ""}, {ask(strings.Repeat("é", 2001)), 400, "INVALID_REQUEST"},
		{ask(strings.Repeat("😀", 2000)), 202, ""}, {ask(strings.Repeat("x", 2001)), 400, "INVALID_REQUEST"}, {ask(strings.Repeat("e\u0301", 1000) + "x"), 400, "INVALID_REQUEST"},
		{ask("  " + strings.Repeat("x", 1998)), 202, ""}, {ask("  " + strings.Repeat("x", 1999)), 400, "INVALID_REQUEST"},
		{`{"text":"a\u0000b"}`, 400, "INVALID_REQUEST"}, {`{"text":"\u0000"}`, 400, "INVALID_REQUEST"}, {"{\"text\":\"a\x00b\"}", 400, "INVALID_REQUEST"},
		{`{"text":"a\ud83d"}`, 400, "INVALID_REQUEST"}, {`{"text":"\ude00a"}`, 400, "INVALID_REQUEST"}, {`{"text":"\ud83dx\ude00"}`, 400, "INVALID_REQUEST"},
		{"{\"text\":\"a\xed\xa0\xbd\"}", 400, "INVALID_REQUEST"}, {`{"text":"\ud83d\ude00\u0001\u202e\ufeff"}`, 202, ""},
		{`{"text":"a","text":"b"}`, 400, "INVALID_REQUEST"}, {`{"text":"a","tenant":"b"}`, 400, "INVALID_REQUEST"}, {`{"text":"a","lineOrigin":"AGENT"}`, 400, "ORIGIN_CLIENT_SET"},
		{longest, 202, ""}, {padded(32768), 202, ""}, {padded(32769), 400, "INVALID_REQUEST"},
		{`{"text":"a","notice":{}}`, 400, "NOTICE_CLIENT_SET"}, {`{}`, 400, "INVALID_REQUEST"}, {`x`, 400, "INVALID_REQUEST"},
	} {
		st, out, raw := r.call("POST", "/experience/v1/sessions/"+s+"/tasks", tok, fmt.Sprintf("question-key-%04d", i), c.body)
		if st != c.st || (c.code != "" && out["code"] != c.code) {
			t.Errorf("%d: %d %s", i, st, raw)
		}
	}
	for _, key := range []string{"", "short", strings.Repeat("k", 129)} {
		if st, _, _ := r.call("POST", "/experience/v1/sessions/"+s+"/tasks", tok, key, ask("x")); st != 400 {
			t.Errorf("key of %d: %d", len(key), st)
		}
	}
	if st, _, _ := r.call("POST", "/experience/v1/sessions", tok, "open-session-key-2", `{"routeId":"answer.other"}`); st != 400 {
		t.Errorf("another route: %d", st)
	}
	for _, p := range []string{"GET /experience/v1/approvals", "GET /experience/v1/evidence/evidence.1", "GET /", "PATCH /experience/v1/sessions/" + s} {
		method, path, _ := strings.Cut(p, " ")
		if st, _, _ := r.call(method, path, tok, "", ""); st != 404 && st != 405 {
			t.Errorf("%s: %d", p, st)
		}
	}
}

func TestEndingsWithoutText(t *testing.T) {
	for name, ending := range map[string]m{
		"withheld":     {"word": "WITHHELD_AT_LAST_CHECK", "operationId": "operation.1", "retryable": true},
		"not answered": {"word": "NOT_ANSWERED", "operationId": "operation.1", "retryable": false, "reason": "NO_MATCH"},
		"unreadable":   {"word": "NOT_ANSWERED", "operationId": "operation.1", "retryable": false, "reason": "ANSWER_SOURCES_UNREADABLE"},
		"too late":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			r.snapshot = func(id string) m {
				if ending == nil {
					return answered(id, 29_500, 30)
				}
				return m{"taskId": id, "state": "TASK_STATE_COMPLETED", "version": 3, "snapshotAt": time.Now().UnixMilli(), "cancelRequested": false, "ending": ending}
			}
			tok := r.signIn("person-ada")
			r.allow(tok, true)
			s := r.open(tok)
			r.call("POST", "/experience/v1/sessions/"+s+"/tasks", tok, "question-key-0001", ask(question))
			_, frames := r.read(s, tok, "", "answer.ended")
			end := frames[len(frames)-1].data
			d, _ := end["display"].(m)
			if d["text"] != nil || end["evidenceRefs"] != nil || end["lineOrigin"] != "SYSTEM" {
				t.Fatalf("%v", end)
			}
			if e, _ := d["ending"].(m); ending != nil && (e["word"] != ending["word"] || e["reason"] != ending["reason"] || e["retryable"] != ending["retryable"]) {
				t.Errorf("the ending: %v", e)
			}
			if (d["textExpired"] == true) != (ending == nil) {
				t.Errorf("textExpired: %v", d)
			}
		})
	}
}

func TestResumeAndTheTextsEnd(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = func(id string) m { return answered(id, 28_500, 30) }
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	s := r.open(tok)
	r.call("POST", "/experience/v1/sessions/"+s+"/tasks", tok, "question-key-0001", ask(question))
	_, all := r.read(s, tok, "", "answer.ended")
	last := all[len(all)-1]
	before := all[len(all)-2].id
	if _, again := r.read(s, tok, before, "answer.ended"); len(again) != 1 || fmt.Sprint(again[0]) != fmt.Sprint(last) {
		t.Errorf("a resume gives another frame: %v", again)
	}
	for _, bad := range []string{"x", "-1", "99999"} {
		if st, _ := r.read(s, tok, bad, ""); st != 400 {
			t.Errorf("Last-Event-ID %s: %d", bad, st)
		}
	}
	time.Sleep(1700 * time.Millisecond)
	st, out, raw := func() (int, m, string) {
		q, _ := http.NewRequest("GET", r.gw.URL+"/experience/v1/sessions/"+s+"/events", nil)
		q.Header.Set("Authorization", "Bearer "+tok)
		q.Header.Set("Last-Event-ID", before)
		res, err := http.DefaultClient.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		var out m
		_ = json.Unmarshal(b, &out)
		return res.StatusCode, out, string(b)
	}()
	if st != 410 || out["code"] != "FRAMES_GONE" || out["lastSeq"] == nil || strings.Contains(raw, "MARKED") {
		t.Errorf("after the text's end: %d %s", st, raw)
	}
	if st, frames := r.read(s, tok, last.id, "task.state"); st != 200 || len(frames) != 1 {
		t.Errorf("resume behind the answer: %d %v", st, frames)
	}
}

func TestTheTaskKeysVector(t *testing.T) {
	got := taskKey("tenant.0123456789abcdef0123456789abcdef", "person."+strings.Repeat("a", 64), "session.example-1", "page-key-0000000001")
	if want := "76bc935fb68f92cea28c399bf2a7e659faaa46b446d032f62d8438f64444846b"; got != want {
		t.Fatalf("%s, want %s", got, want)
	}
}

func TestAStreamOutlivesTheServersLimits(t *testing.T) {
	r := newRig(t, nil)
	from := time.Now()
	r.snapshot = func(id string) m {
		if time.Since(from) < 1800*time.Millisecond {
			return m{"taskId": id, "state": "TASK_STATE_WORKING", "version": 2, "snapshotAt": 1, "cancelRequested": false}
		}
		return answered(id, 0, 30)
	}
	tok := r.signIn("person-ada")
	r.allow(tok, true)
	s := r.open(tok)
	r.call("POST", "/experience/v1/sessions/"+s+"/tasks", tok, "question-key-0001", ask(question))
	if _, frames := r.read(s, tok, "", "answer.ended"); frames[len(frames)-1].event != "answer.ended" {
		t.Fatalf("the stream ended early, after %d frames", len(frames))
	}
}

func TestAnAnswerWithoutAReadableSourceIsNotShown(t *testing.T) {
	for name, change := range map[string]func(e m){
		"no source":       func(e m) { e["references"] = []any{} },
		"place is a text": func(e m) { e["references"].([]any)[0].(m)["reference"].(m)["passage"] = "the text" },
		"digest":          func(e m) { e["references"].([]any)[0].(m)["reference"].(m)["passageDigest"] = "sha256:x" },
		"title beside":    func(e m) { e["references"].([]any)[0].(m)["reference"].(m)["title"] = "x" },
		"another text":    func(e m) { e["references"].([]any)[0].(m)["text"] = strings.ToUpper(passage) },
		"another place":   func(e m) { e["references"].([]any)[0].(m)["reference"].(m)["passage"].(m)["end"] = 9 },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			reads := 0
			r.snapshot = func(id string) m {
				a := answered(id, 0, 30)
				if reads++; reads < 4 {
					change(a["ending"].(m))
				} else { // the task service lets the text go
					delete(a["ending"].(m), "text")
					delete(a["ending"].(m), "references")
				}
				return a
			}
			tok := r.signIn("person-ada")
			r.allow(tok, true)
			s := r.open(tok)
			r.call("POST", "/experience/v1/sessions/"+s+"/tasks", tok, "question-key-0001", ask(question))
			_, frames := r.read(s, tok, "", "answer.ended")
			if d := fmt.Sprint(frames[len(frames)-1].data); strings.Contains(d, "MARKED") || !strings.Contains(d, "textExpired:true") {
				t.Errorf("%s", d)
			}
			if !strings.Contains(r.log.String(), "SNAPSHOT_REFUSED") {
				t.Error("the log doesn't say why")
			}
		})
	}
}

// openWith opens a session as a new browser does: with a key of its own.
func (r *rig) openWith(tok, key string) (int, string, string) {
	r.t.Helper()
	st, out, raw := r.call("POST", "/experience/v1/sessions", tok, key, `{"routeId":"`+route+`"}`)
	id, _ := out["sessionId"].(string)
	return st, id, raw
}

func TestAFifthSessionEndsTheOldestIdleOne(t *testing.T) {
	r := newRig(t, nil)
	r.snapshot = func(id string) m {
		return m{"taskId": id, "state": "TASK_STATE_WORKING", "version": 2, "snapshotAt": time.Now().UnixMilli(), "cancelRequested": false}
	}
	ada, bob := r.signIn("person-ada"), r.signIn("person-bob")
	r.allow(ada, true)
	r.allow(bob, true)
	_, bobs, _ := r.openWith(bob, "open-session-key-0")
	state := func(tok, id string) int {
		st, _, _ := r.call("GET", "/experience/v1/sessions/"+id, tok, "", "")
		return st
	}
	ask := func(id, key string) {
		t.Helper()
		r.read(id, ada, "", "notice.delivered")
		if st, _, raw := r.call("POST", "/experience/v1/sessions/"+id+"/tasks", ada, key, ask(question)); st != 202 {
			t.Fatalf("ask: %d %s", st, raw)
		}
	}
	ids := []string{}
	for i := range 4 {
		st, id, raw := r.openWith(ada, fmt.Sprintf("open-session-key-%d", i))
		if st != 201 {
			t.Fatalf("session %d: %d %s", i+1, st, raw)
		}
		ids = append(ids, id)
		if i == 0 {
			ask(id, "question-key-0001") // the oldest has an open task: it stays
		}
	}
	ended := make(chan int, 1)
	go func() { st, _ := r.read(ids[1], ada, "", "never"); ended <- st }()
	time.Sleep(50 * time.Millisecond)
	// The reading touched the second session; now the third is the one unused for longest.
	st, fifth, raw := r.openWith(ada, "open-session-key-4")
	if st != 201 || state(ada, ids[2]) != 404 {
		t.Fatalf("fifth: %d %s; the third is still there", st, raw)
	}
	for _, id := range []string{ids[0], ids[3], fifth, ids[1]} {
		if state(ada, id) != 200 {
			t.Errorf("a session is gone that should be there")
		}
	}
	if state(bob, bobs) != 200 {
		t.Error("another person's session is gone")
	}
	// The key of an ended session doesn't bring it back.
	if st, _, _ := r.openWith(ada, "open-session-key-2"); st != 404 {
		t.Errorf("the old key: %d", st)
	}
	// Order of use now: ids[0], ids[3], fifth, ids[1]. The first has a task, so ids[3], fifth and then ids[1] with its reader go.
	for i := range 3 {
		if st, id, raw := r.openWith(ada, fmt.Sprintf("open-session-key-1%d", i)); st != 201 {
			t.Fatalf("%d %s", st, raw)
		} else {
			ask(id, fmt.Sprintf("question-key-1%d00", i))
		}
	}
	select {
	case st := <-ended:
		if st != 200 {
			t.Errorf("stream: %d", st)
		}
	case <-time.After(2 * time.Second):
		t.Error("the stream of an ended session goes on")
	}
	// All four have an open task: now, and only now, 429.
	if st, _, raw := r.openWith(ada, "open-session-key-20"); st != 429 || !strings.Contains(raw, "RATE_LIMITED") {
		t.Errorf("%d %s", st, raw)
	}
	if state(ada, ids[0]) != 200 {
		t.Error("a session with an open task was ended")
	}
}

// answeredTask gives the address of an answered question's passages.
func (r *rig) answeredTask(person string) (string, string) {
	r.t.Helper()
	r.snapshot = func(id string) m { return answered(id, 100, 30) }
	tok := r.signIn(person)
	r.allow(tok, true)
	s := r.open(tok)
	st, out, raw := r.call("POST", "/experience/v1/sessions/"+s+"/tasks", tok, "question-key-0001", ask(question))
	if st != 202 {
		r.t.Fatalf("ask: %d %s", st, raw)
	}
	if st, _ := r.read(s, tok, "", "answer.ended"); st != 200 {
		r.t.Fatalf("stream: %d", st)
	}
	return "/experience/v1/sessions/" + s + "/tasks/" + out["taskId"].(string) + "/passages", tok
}

func TestTheWordsOfASource(t *testing.T) {
	r := newRig(t, nil)
	at, tok := r.answeredTask("person-ada")
	for i := range 2 { // each call asks for the permission anew
		st, out, raw := r.call("GET", at, tok, "", "")
		p, _ := out["passages"].([]any)
		if st != 200 || len(out) != 2 || len(p) != 1 || fmt.Sprint(p[0]) != fmt.Sprint(m{"state": "CURRENT", "text": passage}) || r.resolved != i+1 {
			t.Fatalf("%d %s, asked %d times", st, raw, r.resolved)
		}
	}
	if strings.Contains(r.log.String(), "MARKED") {
		t.Error("the log holds the passage")
	}
	// The next call says no: nothing of the last one is left.
	seen := ""
	for _, word := range []string{"PASSAGE_NOT_AVAILABLE", "PASSAGE_MISMATCH"} {
		r.mu.Lock()
		r.resolve = func(w http.ResponseWriter) bool {
			_ = json.NewEncoder(w).Encode(m{"results": []any{m{"reasonCode": word, "retryable": false}}})
			return true
		}
		r.mu.Unlock()
		st, _, raw := r.call("GET", at, tok, "", "")
		if st != 200 || !strings.Contains(raw, `"passages":[{"state":"NOT_AVAILABLE"}]`) || seen != "" && raw != seen {
			t.Fatalf("%s: %d %s", word, st, raw)
		}
		seen = raw
	}
}

func TestPassagesOfNobodyElse(t *testing.T) {
	r := newRig(t, nil)
	at, tok := r.answeredTask("person-ada")
	bob := r.signIn("person-bob")
	r.allow(bob, true)
	other := r.open(bob)
	_, opened, _ := r.call("POST", "/experience/v1/sessions", tok, "open-session-key-2", `{"routeId":"`+route+`"}`)
	own := fmt.Sprint(opened["sessionId"])
	task := at[strings.Index(at, "/tasks/"):]
	for name, c := range map[string][2]string{
		"another person": {at, bob}, "another person's own session": {"/experience/v1/sessions/" + other + task, bob}, "another session of the same person": {"/experience/v1/sessions/" + own + task, tok},
		"unknown task": {strings.Replace(at, "/tasks/task.", "/tasks/task.9", 1), tok}, "more behind": {at + "/1", tok}, "a question mark": {at + "?sourceId=x", tok},
	} {
		if st, out, raw := r.call("GET", c[0], c[1], "", ""); st != 404 || out["code"] != "NOT_FOUND" {
			t.Errorf("%s: %d %s", name, st, raw)
		}
	}
	if st, _, _ := r.call("GET", at, "", "", ""); st != 401 {
		t.Errorf("nobody: %d", st)
	}
	if st, _, _ := r.call("POST", at, tok, "some-key-00000001", "{}"); st != 404 {
		t.Errorf("POST: %d", st)
	}
	if r.resolved != 0 {
		t.Error("the knowledge service was asked")
	}
}

func TestNoPassagesWithoutAnAnswer(t *testing.T) {
	r := newRig(t, nil)
	at, tok := r.answeredTask("person-ada")
	r.mu.Lock()
	r.snapshot = func(id string) m {
		return m{"taskId": id, "state": "TASK_STATE_COMPLETED", "ending": m{"word": "NOT_ANSWERED", "reason": "NO_MATCH", "retryable": false, "operationId": "0a1b2c3d-0001-4000-8000-000000000000"}}
	}
	r.mu.Unlock()
	base := at[:strings.Index(at, "/tasks/")]
	_, out, _ := r.call("POST", base+"/tasks", tok, "question-key-0002", ask(question))
	time.Sleep(100 * time.Millisecond)
	if st, _, raw := r.call("GET", base+"/tasks/"+fmt.Sprint(out["taskId"])+"/passages", tok, "", ""); st != 404 || r.resolved != 0 {
		t.Errorf("%d %s", st, raw)
	}
}

func TestPassagesAreNotBelieved(t *testing.T) {
	r := newRig(t, nil)
	at, tok := r.answeredTask("person-ada")
	good := func() m { return m{"state": "CURRENT", "newerVersionAccepted": false, "text": passage} }
	reply := func(v any) func(http.ResponseWriter) bool {
		return func(w http.ResponseWriter) bool { _ = json.NewEncoder(w).Encode(v); return true }
	}
	with := func(k string, v any) m { g := good(); g[k] = v; return m{"results": []any{g}} }
	for name, f := range map[string]func(http.ResponseWriter) bool{
		"away":          func(w http.ResponseWriter) bool { w.WriteHeader(503); return true },
		"key refused":   func(w http.ResponseWriter) bool { w.WriteHeader(401); return true },
		"not JSON":      func(w http.ResponseWriter) bool { _, _ = io.WriteString(w, "MARKED"); return true },
		"none":          reply(m{"results": []any{}}),
		"two":           reply(m{"results": []any{good(), good()}}),
		"another text":  reply(with("text", "MARKED-OTHER")),
		"longer text":   reply(with("text", passage+"MARKED")),
		"another state": reply(with("state", "OLD")),
		"a member more": reply(with("title", "MARKED")),
		"another word":  reply(m{"results": []any{m{"reasonCode": "MARKED", "retryable": false}}}),
	} {
		r.mu.Lock()
		r.resolve = f
		r.mu.Unlock()
		st, out, raw := r.call("GET", at, tok, "", "")
		if st != 503 || out["code"] != "SOURCE_SERVICE_UNAVAILABLE" || out["retryable"] != true || strings.Contains(raw, "MARKED") {
			t.Errorf("%s: %d %s", name, st, raw)
		}
	}
	if strings.Contains(r.log.String(), "MARKED") {
		t.Error("the log holds a text")
	}
	r.mu.Lock()
	r.resolve = reply(with("state", "SUPERSEDED"))
	r.mu.Unlock()
	if st, _, raw := r.call("GET", at, tok, "", ""); st != 200 || !strings.Contains(raw, `"state":"SUPERSEDED"`) {
		t.Errorf("superseded: %d %s", st, raw)
	}
}

func TestSignOutEndsTheSession(t *testing.T) {
	r := newRig(t, nil)
	at, ada := r.answeredTask("person-ada")
	bob := r.signIn("person-bob")
	s := at[:strings.Index(at, "/tasks/")]
	id := s[strings.LastIndex(s, "/")+1:]
	if st, out, _ := r.call("DELETE", s, bob, "", ""); st != 404 || out["code"] != "NOT_FOUND" {
		t.Errorf("another person ended it: %d", st)
	}
	if st, _, _ := r.call("DELETE", s, "", "", ""); st != 401 {
		t.Errorf("nobody: %d", st)
	}
	// A later token of the same person takes the session up again.
	time.Sleep(1100 * time.Millisecond)
	if st, out, raw := r.call("GET", s, r.signIn("person-ada"), "", ""); st != 200 || out["state"] != "IDLE" {
		t.Errorf("the same person's new token: %d %s", st, raw)
	}
	// One task is still open and a stream reads: both end with the session.
	r.mu.Lock()
	r.snapshot = func(id string) m {
		return m{"taskId": id, "state": "TASK_STATE_WORKING", "version": 2, "snapshotAt": time.Now().UnixMilli(), "cancelRequested": false}
	}
	r.mu.Unlock()
	if st, _, raw := r.call("POST", s+"/tasks", ada, "question-key-0002", ask(question)); st != 202 {
		t.Fatalf("%d %s", st, raw)
	}
	ended := make(chan int, 1)
	go func() { st, _ := r.read(id, ada, "", "never"); ended <- st }()
	time.Sleep(50 * time.Millisecond)
	if st, _, raw := r.call("DELETE", s, ada, "", ""); st != 204 || raw != "" {
		t.Fatalf("sign out: %d %s", st, raw)
	}
	select {
	case st := <-ended:
		if st != 200 {
			t.Errorf("stream: %d", st)
		}
	case <-time.After(2 * time.Second):
		t.Error("the stream goes on after the end")
	}
	for _, c := range [][2]string{{"GET", s}, {"GET", s + "/events"}, {"GET", at}, {"DELETE", s}} {
		if st, _, raw := r.call(c[0], c[1], ada, "", ""); st != 404 || strings.Contains(raw, "MARKED") {
			t.Errorf("%s after the end: %d %s", c[0], st, raw)
		}
	}
	if st, _, _ := r.call("POST", s+"/tasks", ada, "question-key-0003", ask(question)); st != 404 {
		t.Errorf("a question after the end: %d", st)
	}
	if st, _, _ := r.call("DELETE", "/experience/v1/sessions", ada, "", ""); st != 404 {
		t.Errorf("DELETE of all: %d", st)
	}
}
