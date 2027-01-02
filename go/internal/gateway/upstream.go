package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"planeon/runtime/internal/identity"
	"planeon/runtime/internal/strict"
)

const (
	accessType  = "urn:ietf:params:oauth:token-type:access_token"
	exchangeFor = "urn:ietf:params:oauth:grant-type:token-exchange"
	maxAnswer   = 262144
	keepForTask = time.Second // with less left no task is sent

	policyAnswer   = "harness.planeon.ai/policy-decision/v1alpha1"
	longestVerdict = 30 * time.Second // policy-decision gives none for longer
)

var decisionForm = regexp.MustCompile(`\Adecision\.[0-9a-f]{32}\z`)

// away is why somebody behind gave no answer that counts: a closed word for the log.
type away string

func (a away) Error() string { return string(a) }

type held struct {
	token string
	until time.Time
}

// nextToken gives the person's token for one next service. The token that
// came in is never sent there; it goes to the sign-in service alone.
func (g *Gateway) nextToken(ctx context.Context, p identity.Person, token, service, scope string) (string, error) {
	name := sha256.Sum256([]byte(service + " " + token))
	g.tokensMu.Lock()
	h, ok := g.tokens[name]
	g.tokensMu.Unlock()
	if ok && time.Now().Before(h.until) {
		return h.token, nil
	}
	secret, err := g.c.ExchangeSecret()
	if err != nil {
		return "", away("EXCHANGE_SECRET_NOT_READ")
	}
	form := url.Values{"grant_type": {exchangeFor}, "subject_token": {token}, "subject_token_type": {accessType},
		"requested_token_type": {accessType}, "scope": {scope}}
	// The sign-in service is not ours: none of our own headers goes to it.
	r, err := http.NewRequestWithContext(ctx, "POST", g.c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", away("EXCHANGE_NOT_REACHABLE")
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(url.QueryEscape(g.c.ExchangeClientID), url.QueryEscape(secret))
	status, b, err := send(g.signIn, r, 65536)
	if err != nil {
		return "", away("EXCHANGE_NOT_REACHABLE")
	}
	if status != 200 {
		return "", away("EXCHANGE_REFUSED")
	}
	m, err := strict.Object(b)
	next, ok := m["access_token"].(string)
	kind, _ := m["token_type"].(string)
	_, renewal := m["refresh_token"]
	if err != nil || !ok || renewal || m["issued_token_type"] != accessType || !strings.EqualFold(kind, "Bearer") {
		return "", away("EXCHANGE_ANSWER_REFUSED")
	}
	q, err := g.c.Registry.Check(next, service, time.Now())
	if err != nil {
		return "", away("EXCHANGE_TOKEN_REFUSED")
	}
	if q.Issuer != p.Issuer || q.Subject != p.Subject {
		return "", away("EXCHANGE_ANOTHER_PERSON")
	}
	until := q.Expires
	if p.Expires.Before(until) {
		until = p.Expires
	}
	g.tokensMu.Lock()
	defer g.tokensMu.Unlock()
	now := time.Now()
	for k, h := range g.tokens {
		if !now.Before(h.until) || len(g.tokens) >= 1024 {
			delete(g.tokens, k)
		}
	}
	g.tokens[name] = held{next, until}
	return next, nil
}

func (g *Gateway) send(r *http.Request, most int64) (int, []byte, error) {
	return send(g.client, r, most)
}

func send(by *http.Client, r *http.Request, most int64) (int, []byte, error) {
	res, err := by.Do(r)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, most+1))
	if err != nil || int64(len(b)) > most {
		return 0, nil, away("ANSWER_TOO_LARGE")
	}
	return res.StatusCode, b, nil
}

// ours makes a request to a service of ours, with the time that is left.
func (g *Gateway) ours(ctx context.Context, method, address, correlation string, body []byte) (*http.Request, error) {
	r, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	end, _ := ctx.Deadline()
	left := time.Until(end).Milliseconds()
	if left < 1 {
		return nil, away("NO_TIME")
	}
	r.Header.Set("Planeon-Time-Left-Ms", strconv.FormatInt(min(left, 600000), 10))
	r.Header.Set("X-Correlation-Id", correlation)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	return r, nil
}

// asPerson says to orchestration-api who calls and for whom: by the person's
// own token made out for it, or, PROVISIONAL, by a statement of the short id.
func (g *Gateway) asPerson(r *http.Request, p identity.Person, token string) error {
	if g.c.TasksCallerKey != nil {
		k, err := g.c.TasksCallerKey()
		if err != nil {
			return away("CALLER_KEY_NOT_READ")
		}
		r.Header.Set("Planeon-Workload-Token", k)
	}
	if g.c.StatePerson {
		r.Header.Set("Planeon-Asked-By", p.ShortID())
		return nil
	}
	next, err := g.nextToken(r.Context(), p, token, tasksName, g.c.TasksScope)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+next)
	return nil
}

// verdict reads policy-decision's answer, a yes as strictly as a no: exactly
// its eleven members, about this person and this question, and judged between
// asked and now. A yes has no reason, and no obligation, for the gateway knows
// none that it could keep.
func verdict(b, question []byte, p identity.Person, asked, now time.Time) (allowed, ok bool) {
	m, err := strict.Object(b)
	if err != nil || len(m) != 11 {
		return false, false
	}
	for _, name := range []string{"schemaVersion", "decisionId", "organizationId", "subjectId", "requestDigest", "policyDigest",
		"allowed", "reasonCode", "obligations", "evaluatedAt", "expiresAt"} {
		if _, there := m[name]; !there {
			return false, false
		}
	}
	d := sha256.Sum256(question)
	if m["schemaVersion"] != policyAnswer || m["organizationId"] != p.OrganizationID || m["subjectId"] != p.Subject ||
		m["requestDigest"] != "sha256:"+hex.EncodeToString(d[:]) {
		return false, false
	}
	decision, _ := m["decisionId"].(string)
	policy, _ := m["policyDigest"].(string)
	reason, _ := m["reasonCode"].(string)
	obligations, list := m["obligations"].([]any)
	from, ok1 := wholeSecond(m["evaluatedAt"])
	to, ok2 := wholeSecond(m["expiresAt"])
	allowed, ok = m["allowed"].(bool)
	if !ok || !ok1 || !ok2 || !list || !decisionForm.MatchString(decision) || !digestForm.MatchString(policy) {
		return false, false
	}
	if allowed && (m["reasonCode"] != nil || len(obligations) > 0) || !allowed && (reason == "" || reason == "ALLOW" || utf8.RuneCountInString(reason) > 128) {
		return false, false
	}
	// The end isn't compared with now: a yes lives one second, counted from the last whole one, so an honest yes
	// can be over when it arrives. It is used once, at once, and never kept.
	if span := to.Sub(from); span < time.Second || span > longestVerdict || from.Before(asked.Truncate(time.Second)) || from.After(now) {
		return false, false
	}
	return allowed, true
}

func wholeSecond(v any) (time.Time, bool) {
	s, _ := v.(string)
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	return t, err == nil && len(s) == 20 // Parse takes parts of a second, this form has none
}

// mayAsk asks policy-decision whether this person may submit a task here.
// Only a whole and fitting answer counts; anything else is an error, never a no.
func (g *Gateway) mayAsk(ctx context.Context, p identity.Person, token, correlation string) (bool, error) {
	next, err := g.nextToken(ctx, p, token, policyName, g.c.PolicyScope)
	if err != nil {
		return false, err
	}
	// Sorted members and no blanks: the digest over these bytes is also the one over the canonical form.
	question := []byte(`{"action":"task:submit","attributes":{},"mutation":true,"resource":{"id":"` + g.c.RouteID + `","kind":"runtime.route"}}`)
	r, err := g.ours(ctx, "POST", g.c.PolicyURL+"/trust/v1/policy:decide", correlation, question)
	if err != nil {
		return false, err
	}
	r.Header.Set("Authorization", "Bearer "+next)
	asked := time.Now()
	status, b, err := g.send(r, 65536)
	if err != nil || status != 200 {
		return false, away("POLICY_AWAY")
	}
	allowed, ok := verdict(b, question, p, asked, time.Now())
	if !ok {
		return false, away("POLICY_ANSWER_REFUSED")
	}
	return allowed, nil
}

// taskKey is the derived key that orchestration-api sees.
func taskKey(organization, person, session, pageKey string) string {
	d := sha256.Sum256(strict.CanonicalList("planeon.task-key.v1", organization, person, session, pageKey))
	return hex.EncodeToString(d[:])
}

var taskStates = map[string]bool{ // state -> is it an end
	"TASK_STATE_SUBMITTED": false, "TASK_STATE_WORKING": false, "TASK_STATE_INPUT_REQUIRED": false, "TASK_STATE_AUTH_REQUIRED": false,
	"TASK_STATE_COMPLETED": true, "TASK_STATE_FAILED": true, "TASK_STATE_CANCELED": true, "TASK_STATE_REJECTED": true}

// submit sends the question once. After an error a task may exist all the
// same; the same key then finds it.
func (g *Gateway) submit(ctx context.Context, who identity.Person, token, correlation, key, text string) (id, state string, p *problem, err error) {
	body, _ := json.Marshal(map[string]string{"routeId": g.c.RouteID, "text": text})
	r, err := g.ours(ctx, "POST", g.c.TasksURL+"/runtime/v1/tasks", correlation, body)
	if err == nil {
		err = g.asPerson(r, who, token)
	}
	if err != nil {
		return "", "", nil, err
	}
	r.Header.Set("Idempotency-Key", key)
	status, b, err := g.send(r, 4096)
	if err != nil {
		return "", "", nil, away("TASKS_AWAY")
	}
	switch status {
	case 202:
	case 403:
		return "", "", forbidden, nil
	case 409:
		return "", "", conflict, nil
	case 422:
		return "", "", textRefused, nil
	default:
		return "", "", nil, away("TASKS_STATUS_" + strconv.Itoa(status))
	}
	m, err := strict.Object(b)
	id, _ = m["taskId"].(string)
	state, _ = m["state"].(string)
	if _, known := taskStates[state]; err != nil || !known || !validID(id) || len(m) != 2 {
		return "", "", nil, away("TASKS_ANSWER_REFUSED")
	}
	return id, state, nil, nil
}

// snapshot is what the gateway takes from a task's snapshot.
type snapshot struct {
	state   string
	ending  map[string]any
	text    string
	refs    []any // the four members alone: the text waits for its own permission check
	until   time.Time
	expired bool
}

var (
	uuidForm   = regexp.MustCompile(`\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z`)
	digestForm = regexp.MustCompile(`\Asha256:[0-9a-f]{64}\z`)
	reasons    = map[any]bool{"INDEX_UNAVAILABLE": true, "INDEX_STALE": true, "PERMISSION_UNAVAILABLE": true, "MODEL_UNAVAILABLE": true,
		"PASSAGE_SUPERSEDED": true, "LAST_CHECK_UNAVAILABLE": true, "NO_MATCH": true, "SEARCH_NOT_PERMITTED": true, "BUDGET_EXHAUSTED": true,
		"ANSWER_SOURCES_UNREADABLE": true}
)

func (g *Gateway) look(ctx context.Context, who identity.Person, token, correlation, id string) (*snapshot, error) {
	r, err := g.ours(ctx, "GET", g.c.TasksURL+"/runtime/v1/tasks/"+id, correlation, nil)
	if err == nil {
		err = g.asPerson(r, who, token)
	}
	if err != nil {
		return nil, err
	}
	asked := time.Now() // before the question, so a text's end is never late
	status, b, err := g.send(r, 4<<20)
	if err != nil {
		return nil, away("TASKS_AWAY")
	}
	if status != 200 {
		return nil, away("TASKS_STATUS_" + strconv.Itoa(status))
	}
	m, err := strict.Object(b)
	if err != nil || m["taskId"] != id {
		return nil, away("SNAPSHOT_REFUSED")
	}
	return readSnapshot(m, asked)
}

func readSnapshot(m map[string]any, asked time.Time) (*snapshot, error) {
	s := &snapshot{}
	s.state, _ = m["state"].(string)
	if _, known := taskStates[s.state]; !known {
		return nil, away("SNAPSHOT_REFUSED")
	}
	e, there := m["ending"].(map[string]any)
	if s.state != "TASK_STATE_COMPLETED" || !there {
		return s, nil
	}
	op, _ := e["operationId"].(string)
	retryable, ok := e["retryable"].(bool)
	if !validID(op) && !uuidForm.MatchString(op) || !ok {
		return nil, away("SNAPSHOT_REFUSED")
	}
	s.ending = map[string]any{"word": e["word"], "retryable": retryable, "operationId": op}
	switch e["word"] {
	case "WITHHELD_AT_LAST_CHECK":
		return s, nil
	case "NOT_ANSWERED":
		if !reasons[e["reason"]] {
			return nil, away("SNAPSHOT_REFUSED")
		}
		s.ending["reason"] = e["reason"]
		return s, nil
	case "ANSWERED":
	default:
		return nil, away("SNAPSHOT_REFUSED")
	}
	at, ok1 := strict.Whole(m["snapshotAt"])
	checked, ok2 := strict.Whole(e["lastCheckRequestedAt"])
	show, ok3 := strict.Whole(e["showForSeconds"])
	left := time.Duration(show*1000-(at-checked)) * time.Millisecond
	s.until = asked.Add(left)
	if !ok1 || !ok2 || !ok3 || show < 1 || show > 30 || at < checked || time.Until(s.until) < time.Second || e["text"] == nil && e["references"] == nil {
		s.expired = true
		return s, nil
	}
	s.text, _ = e["text"].(string)
	refs, _ := e["references"].([]any)
	if s.text == "" || len(s.text) > 4*maxAnswer || len([]rune(s.text)) > maxAnswer || len(refs) < 1 || len(refs) > 16 {
		return nil, away("SNAPSHOT_REFUSED")
	}
	for _, x := range refs {
		// An answer is not shown unless each source holds together: the text's
		// own digest and length are the ones that its reference names.
		row, _ := x.(map[string]any)
		text, hasText := row["text"].(string)
		ref, ok := row["reference"].(map[string]any)
		sum := sha256.Sum256([]byte(text))
		source, _ := ref["sourceId"].(string)
		version, _ := ref["documentVersion"].(string)
		digest, _ := ref["passageDigest"].(string)
		place, _ := ref["passage"].(map[string]any)
		from, ok1 := strict.Whole(place["start"])
		to, ok2 := strict.Whole(place["end"])
		if !ok || !hasText || len(row) != 2 || len(ref) != 4 || source == "" || len(source) > 200 || !digestForm.MatchString(version) ||
			digest != "sha256:"+hex.EncodeToString(sum[:]) || len(place) != 2 || !ok1 || !ok2 || to <= from || to-from != int64(len(text)) {
			return nil, away("SNAPSHOT_REFUSED")
		}
		s.refs = append(s.refs, ref)
	}
	return s, nil
}
