// Package gateway lets a signed-in person open a session, ask a question and
// read its answer as a stream of frames. It does the work of both planned
// gateways. Sessions live in memory alone: a restart forgets them.
package gateway

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"planeon/runtime/internal/identity"
	"planeon/runtime/internal/record"
	"planeon/runtime/internal/strict"
)

// The services as the tenant's registry names them.
const (
	ownName      = "experience-gateway"
	policyName   = "policy-decision"
	tasksName    = "orchestration-api"
	maxBody      = 32 << 10
	maxQuestion  = 2000 // characters, counted as Unicode code points as sent; so 8,000 bytes at most
	maxSessions  = 4    // open ones of a person
	maxStreams   = 8    // of a session
	maxOpenTasks = 8    // of a session
	maxTasks     = 200  // of a session, refused questions counted
	maxPace      = 30   // questions of a person in a minute, refused ones counted
	maxKeys      = 1000 // of a person's openings, each kept for keepKeys
	maxRefusals  = 60   // log lines in a minute about tokens that are no good
	keepKeys     = 24 * time.Hour
	idleAfter    = 2 * time.Hour
	maxSession   = 48 * time.Hour
	replayWindow = time.Hour
	writeLimit   = 30 * time.Second
	noticeWait   = time.Second // for a notice that is being written when its page already asks
	base         = "/experience/v1/sessions"
)

var (
	idForm     = regexp.MustCompile(`\A[a-z][a-z0-9]*(?:[.-][a-z0-9]+)+\z`)
	passagesOf = regexp.MustCompile(`\Atasks/([a-z0-9.-]{1,128})/passages\z`)
	keyForm    = regexp.MustCompile(`\A[\x21-\x7e]{16,128}\z`)
	seqForm    = regexp.MustCompile(`\A(?:0|[1-9][0-9]{0,15})\z`)
)

func validID(s string) bool { return len(s) <= 128 && idForm.MatchString(s) }

// Record is what the gateway needs of record.Record: Write returns when the
// entry is on the disk; if it can't get there, late is owed instead.
type Record interface {
	Write(entry, late record.Entry) error
	Writable() bool
}

// Config is all that the gateway needs to run.
type Config struct {
	Registry                        *identity.Registry
	RouteID                         string
	PolicyURL, TasksURL, TokenURL   string
	ExchangeClientID                string
	PolicyScope, TasksScope         string
	ExchangeSecret                  func() (string, error)
	TasksCallerKey                  func() (string, error) // nil: no such header is sent
	StatePerson                     bool                   // PROVISIONAL: name the person to orchestration-api by a statement, not by a token
	NoticeID, NoticeDigest          string
	PassagesURL                     string
	PassagesKey                     func() (string, error) // opens passages:resolve alone
	Trust                           *x509.CertPool         // the installation's one CA, for our own services; nil: no https address answers
	SignInTrust                     *x509.CertPool         // the CA of the customer's sign-in service
	Record                          Record                 // the installation's own record of each question
	PollEvery, Heartbeat, CallLimit time.Duration
	AnswerLimit                     time.Duration // from the 202 on; longer than the task service's own time for a task
	Log                             *slog.Logger
}

// Gateway serves the routes under /experience/v1.
type Gateway struct {
	c      Config
	client *http.Client // for our own services
	signIn *http.Client
	stop   chan struct{}
	once   sync.Once
	wg     sync.WaitGroup

	mu       sync.Mutex
	sessions map[string]*session
	opened   map[string][]opening   // person -> the keys of route 1, in order of time
	asked    map[string][]time.Time // person -> their questions of the last minute
	pace     int
	swept    time.Time

	refusals struct {
		mu    sync.Mutex
		since time.Time
		n     int
	}

	tokensMu sync.Mutex
	tokens   map[[32]byte]held // for the next services, in memory alone
}

// New checks the settings.
func New(c Config) (*Gateway, error) {
	if c.Registry == nil || !validID(c.RouteID) || c.PolicyURL == "" || c.TasksURL == "" || c.TokenURL == "" || c.ExchangeClientID == "" ||
		c.PolicyScope == "" || c.TasksScope == "" || c.PolicyScope == c.TasksScope || c.ExchangeSecret == nil || c.NoticeID == "" || c.NoticeDigest == "" ||
		c.PassagesURL == "" || c.PassagesKey == nil || c.PollEvery <= 0 || c.Heartbeat <= 0 || c.CallLimit <= 0 || c.AnswerLimit <= 0 || c.AnswerLimit > time.Hour || c.Log == nil || c.Record == nil ||
		c.StatePerson && c.TasksCallerKey == nil {
		return nil, errors.New("gateway: a setting is missing or wrong")
	}
	// There is one exchangeAddress, and a person's token goes nowhere but to the sign-in service that made it.
	if c.Registry.Issuers() != 1 {
		return nil, errors.New("gateway: the registry has more than one issuer, and this gateway serves one organization")
	}
	needed := []string{ownName, policyName}
	if !c.StatePerson { // else orchestration-api gets no token
		needed = append(needed, tasksName)
	}
	for _, s := range needed {
		if !c.Registry.Audience(s) {
			return nil, errors.New("gateway: the registry has no audience for " + s)
		}
	}
	g := &Gateway{c: c, stop: make(chan struct{}), sessions: map[string]*session{}, opened: map[string][]opening{}, asked: map[string][]time.Time{}, pace: maxPace, tokens: map[[32]byte]held{}}
	g.client, g.signIn = caller(c.Trust, tls.VersionTLS13), caller(c.SignInTrust, tls.VersionTLS12)
	return g, nil
}

// Callers gives both callers, so that a test sees which CA each one believes.
func (g *Gateway) Callers() (ourServices, signIn *http.Client) { return g.client, g.signIn }

// caller trusts the given CA alone. No proxy from the environment, and no redirect is followed.
func caller(trust *x509.CertPool, oldest uint16) *http.Client {
	if trust == nil { // without this the system's own list would count
		trust = x509.NewCertPool()
	}
	return &http.Client{
		Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 16, IdleConnTimeout: time.Minute,
			TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: oldest}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Close stops everything that runs behind the routes, streams included.
func (g *Gateway) Close() {
	g.once.Do(func() { close(g.stop) })
	g.wg.Wait()
	g.tellRefusals()
	g.client.CloseIdleConnections()
	g.signIn.CloseIdleConnections()
}

func randomID(kind string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return kind + "." + hex.EncodeToString(b)
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// problem is one word of the closed list of errors.
type problem struct {
	status    int
	code      string
	retryable bool
	extra     map[string]any
}

var (
	invalid         = &problem{status: 400, code: "INVALID_REQUEST"}
	originSet       = &problem{status: 400, code: "ORIGIN_CLIENT_SET"}
	noticeSet       = &problem{status: 400, code: "NOTICE_CLIENT_SET"}
	unauthenticated = &problem{status: 401, code: "UNAUTHENTICATED"}
	forbidden       = &problem{status: 403, code: "FORBIDDEN"}
	notFound        = &problem{status: 404, code: "NOT_FOUND"}
	conflict        = &problem{status: 409, code: "IDEMPOTENCY_CONFLICT"}
	sessionEnded    = &problem{status: 409, code: "SESSION_ENDED"}
	sessionFull     = &problem{status: 409, code: "SESSION_FULL"}
	noticeMissing   = &problem{status: 409, code: "NOTICE_NOT_DELIVERED"}
	textRefused     = &problem{status: 422, code: "TEXT_REFUSED"}
	rateLimited     = &problem{status: 429, code: "RATE_LIMITED", retryable: true}
	taskServiceAway = &problem{status: 503, code: "TASK_SERVICE_UNAVAILABLE", retryable: true}

	storeAway         = &problem{status: 503, code: "STORE_UNAVAILABLE", retryable: true} // the record takes no line
	sourceServiceAway = &problem{status: 503, code: "SOURCE_SERVICE_UNAVAILABLE", retryable: true}
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// call is one request with what is known of it.
type call struct {
	g           *Gateway
	w           http.ResponseWriter
	r           *http.Request
	person      identity.Person
	token       string
	correlation string
}

func (c *call) fail(p *problem) {
	out := map[string]any{"code": p.code, "retryable": p.retryable, "correlationId": c.correlation}
	for k, v := range p.extra {
		out[k] = v
	}
	if p.status == 401 {
		c.w.Header().Set("WWW-Authenticate", "Bearer")
		c.w.Header().Set("Connection", "close") // a stranger keeps no place on callPort
	}
	writeJSON(c.w, p.status, out)
}

// note writes one log line: closed words and our own numbers, nothing of the caller's.
func (g *Gateway) note(correlation, event string, attrs ...any) {
	g.c.Log.Info(event, append([]any{"correlationId", correlation}, attrs...)...)
}

// noteRefusal writes maxRefusals lines a minute at most, for anybody can cause
// them. The rest is counted, and the count is told with the next one or at the end.
func (g *Gateway) noteRefusal(correlation, reason string, now time.Time) {
	r := &g.refusals
	r.mu.Lock()
	left := 0
	if now.Sub(r.since) >= time.Minute {
		left, r.since, r.n = r.n-maxRefusals, now, 0
	}
	r.n++
	write := r.n <= maxRefusals
	r.mu.Unlock()
	g.tellLeft(left)
	if write {
		g.note(correlation, "refused", "reason", reason)
	}
}

// tellRefusals is for the end: it tells what is not told yet.
func (g *Gateway) tellRefusals() {
	r := &g.refusals
	r.mu.Lock()
	left := r.n - maxRefusals
	r.n = 0
	r.mu.Unlock()
	g.tellLeft(left)
}

func (g *Gateway) tellLeft(left int) {
	if left > 0 {
		g.c.Log.Info("refused without a line", "count", left)
	}
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	c := &call{g: g, w: w, r: r, correlation: newUUID()}
	// Who is calling comes first, on every address.
	bearer := r.Header.Values("Authorization")
	var err error = identity.Refusal("HEADER_REFUSED")
	if len(bearer) == 1 && strings.HasPrefix(bearer[0], "Bearer ") {
		c.token = bearer[0][len("Bearer "):]
		c.person, err = g.c.Registry.Check(c.token, ownName, time.Now())
	}
	if err != nil {
		g.noteRefusal(c.correlation, err.Error(), time.Now())
		c.fail(unauthenticated)
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, base)
	if !ok || r.URL.RawQuery != "" {
		c.fail(notFound)
		return
	}
	id, tail := "", ""
	if path != "" {
		id, tail, _ = strings.Cut(path[1:], "/")
		if path[0] != '/' || !validID(id) {
			c.fail(notFound)
			return
		}
	}
	switch {
	case path == "" && r.Method == "POST":
		c.openSession()
	case id != "" && path == "/"+id && r.Method == "GET":
		c.withSession(id, (*call).showSession)
	case id != "" && path == "/"+id && r.Method == "DELETE":
		c.withSession(id, (*call).closeSession)
	case id != "" && tail == "events" && r.Method == "GET":
		c.withSession(id, (*call).stream)
	case id != "" && tail == "tasks" && r.Method == "POST":
		c.withSession(id, (*call).newTask)
	case id != "" && passagesOf.MatchString(tail) && r.Method == "GET":
		c.withSession(id, func(c *call, s *session) { c.passages(s, passagesOf.FindStringSubmatch(tail)[1]) })
	default:
		c.fail(notFound)
	}
}

// body reads a closed JSON object that has exactly the one member, a text. The
// longest right one has some 24,000 bytes: each character as two \uXXXX.
func (c *call) body(member string) (string, *problem) {
	if c.r.Header.Get("Content-Type") != "application/json" || len(c.r.Header.Values("Content-Type")) != 1 {
		return "", invalid
	}
	b, err := io.ReadAll(http.MaxBytesReader(c.w, c.r.Body, maxBody))
	if err != nil {
		return "", invalid
	}
	m, err := strict.Object(b)
	if err != nil {
		return "", invalid
	}
	if _, there := m["lineOrigin"]; there {
		return "", originSet
	}
	if _, there := m["notice"]; there {
		return "", noticeSet
	}
	s, ok := m[member].(string)
	if !ok || len(m) != 1 {
		return "", invalid
	}
	return s, nil
}

func (c *call) key() (string, *problem) {
	k := c.r.Header.Values("Idempotency-Key")
	if len(k) != 1 || !keyForm.MatchString(k[0]) {
		return "", invalid
	}
	return k[0], nil
}
