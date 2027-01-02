package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"planeon/runtime/internal/testcerts"
	"planeon/runtime/internal/testnet"
)

func secure(t *testing.T, c *tls.Config, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := testnet.NewUnstartedServer(h)
	s.TLS, s.Config.ErrorLog = c, log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// Whom the gateway believes when it calls: our own services by the one CA and
// TLS 1.3, the customer's sign-in service by its own CA and TLS 1.2 or newer.
func TestWhomTheGatewayCalls(t *testing.T) {
	ours, theirs, foreign := testcerts.New(t), testcerts.New(t), testcerts.New(t)
	var calls atomic.Int32
	serve := func(ca *testcerts.CA, newest uint16, names ...string) string {
		return secure(t, &tls.Config{Certificates: []tls.Certificate{ca.Pair(names...)}, MinVersion: tls.VersionTLS10, MaxVersion: newest},
			func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }).URL
	}
	good, old := serve(ours, tls.VersionTLS13, "127.0.0.1"), serve(ours, tls.VersionTLS12, "127.0.0.1")
	signIn, oldSignIn := serve(theirs, tls.VersionTLS13, "127.0.0.1"), serve(theirs, tls.VersionTLS12, "127.0.0.1")
	older := serve(theirs, tls.VersionTLS11, "127.0.0.1")
	unknown, otherName := serve(foreign, tls.VersionTLS13, "127.0.0.1"), serve(ours, tls.VersionTLS13, "planeon-other")
	plain := testnet.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer plain.Close()

	trust := func(a, b *x509.CertPool) *Gateway {
		return newRig(t, func(c *Config) { c.Trust, c.SignInTrust = a, b }).gateway()
	}
	g, nobody := trust(ours.Pool(), theirs.Pool()), trust(nil, nil)
	for _, c := range []struct {
		name    string
		by      *http.Client
		address string
		reached bool
	}{
		{"our service", g.client, good, true},
		{"our service with TLS 1.2", g.client, old, false},
		{"a foreign CA", g.client, unknown, false},
		{"another name", g.client, otherName, false},
		{"the sign-in's CA for a service of ours", g.client, signIn, false},
		{"plain http behind an https address", g.client, strings.Replace(plain.URL, "http:", "https:", 1), false},
		{"the sign-in service", g.signIn, signIn, true},
		{"the sign-in service with TLS 1.2", g.signIn, oldSignIn, true},
		{"the sign-in service with TLS 1.1", g.signIn, older, false},
		{"our CA for the sign-in service", g.signIn, good, false},
		{"no CA is known", nobody.client, good, false},
		{"no CA is known for the sign-in", nobody.signIn, signIn, false},
	} {
		before := calls.Load()
		res, err := c.by.Get(c.address)
		if err == nil {
			res.Body.Close()
		}
		if (err == nil) != c.reached || (calls.Load() != before) != c.reached {
			t.Errorf("%s: %v, %d calls", c.name, err, calls.Load()-before)
		}
		// The system's own list of CAs must never be asked: it is another door.
		if tr := c.by.Transport.(*http.Transport); tr.TLSClientConfig.RootCAs == nil || tr.Proxy != nil {
			t.Errorf("%s: the system's list or a proxy counts", c.name)
		}
	}
}

// The whole way with a neighbour that speaks TLS, then with one of a foreign CA.
func TestAQuestionOverTLS(t *testing.T) {
	ours, foreign := testcerts.New(t), testcerts.New(t)
	for name, c := range map[string]struct {
		ca     *testcerts.CA
		status int
	}{"ours": {ours, 202}, "foreign": {foreign, 503}} {
		t.Run(name, func(t *testing.T) {
			var r *rig
			policy := secure(t, &tls.Config{Certificates: []tls.Certificate{c.ca.Pair("127.0.0.1")}, MinVersion: tls.VersionTLS13},
				func(w http.ResponseWriter, q *http.Request) { r.servePolicy(w, q) })
			r = newRig(t, func(x *Config) { x.PolicyURL, x.Trust = policy.URL, ours.Pool() })
			r.snapshot = inState("TASK_STATE_FAILED")
			tok := r.signIn("person-ada")
			r.allow(tok, true)
			st, _, raw := r.call("POST", sessions+"/"+r.open(tok)+"/tasks", tok, "question-key-0001", ask(question))
			if asked, _ := r.counts(); st != c.status || (asked == 1) != (c.status == 202) {
				t.Errorf("%d %s, policy asked %d times", st, raw, asked)
			}
		})
	}
}

// Health has a port of its own: on this one its addresses are like any other.
func TestNoHealthOnTheCallPort(t *testing.T) {
	r := newRig(t, nil)
	for _, p := range []string{"/health/live", "/health/ready"} {
		if st, _, raw := r.call("GET", p, "", "", ""); st != 401 {
			t.Errorf("%s: %d %s", p, st, raw)
		}
	}
}
