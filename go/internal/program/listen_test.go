package program

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"planeon/runtime/internal/testcerts"
	"planeon/runtime/internal/testnet"
)

// check opens no port, so another address than this machine's is only judged here, never served.
func TestWhereAProgramMayListen(t *testing.T) {
	ca := testcerts.New(t)
	certificate, key := ca.Files("127.0.0.1")
	other, _ := ca.Files("127.0.0.1")
	b, _ := os.ReadFile(key)
	for name, c := range map[string]struct {
		l    Listening
		good bool
	}{
		"this machine, plain":         {Listening{"127.0.0.1", 8443, 8080, "", ""}, true},
		"this machine, TLS":           {Listening{"127.0.0.1", 8443, 8080, certificate, key}, true},
		"everybody, TLS":              {Listening{"0.0.0.0", 8443, 8080, certificate, key}, true},
		"everybody, plain":            {Listening{"0.0.0.0", 8443, 8080, "", ""}, false},
		"another address, plain":      {Listening{"10.0.0.1", 8443, 8080, "", ""}, false},
		"this machine otherwise":      {Listening{"::ffff:127.0.0.1", 8443, 8080, "", ""}, false},
		"a name":                      {Listening{"localhost", 8443, 8080, certificate, key}, false},
		"no address":                  {Listening{"", 8443, 8080, certificate, key}, false},
		"a certificate without a key": {Listening{"127.0.0.1", 8443, 8080, certificate, ""}, false},
		"a key without a certificate": {Listening{"127.0.0.1", 8443, 8080, "", key}, false},
		"another one's key":           {Listening{"127.0.0.1", 8443, 8080, other, key}, false},
		"no such file":                {Listening{"127.0.0.1", 8443, 8080, certificate, key + "x"}, false},
		"one port for both":           {Listening{"127.0.0.1", 8443, 8443, "", ""}, false},
		"no port":                     {Listening{"127.0.0.1", 0, 8080, "", ""}, false},
	} {
		if _, err := c.l.check(); (err == nil) != c.good {
			t.Errorf("%s: %v", name, err)
		}
	}
	for mode, good := range modes {
		if _, err := (Listening{"127.0.0.1", 8443, 8080, certificate, ca.Mode(b, mode)}).check(); (err == nil) != good {
			t.Errorf("a key with mode %o: %v", mode, err)
		}
	}
}

// modes of a file with a secret or a key: a cluster hands it over as 0440.
var modes = map[os.FileMode]bool{0o400: true, 0o440: true, 0o600: true, 0o640: true,
	0o644: false, 0o660: false, 0o604: false, 0o620: false, 0o610: false, 0o601: false, 0o602: false}

// inMemory opens the door as Open does, but at two places in memory.
func (l Listening) inMemory(t *testing.T, bound int) (door *Door, calls, health string) {
	t.Helper()
	at := map[string]string{}
	door, err := l.open(func(address string) (net.Listener, error) {
		n := testnet.Listen()
		at[address] = n.Addr().String()
		return n, nil
	}, bound, bound)
	if err != nil {
		t.Fatal(err)
	}
	return door, at["127.0.0.1:8443"], at["127.0.0.1:8080"]
}

// words is a log that a test reads while the program writes.
type words struct {
	mu   sync.Mutex
	said bytes.Buffer
}

func (w *words) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.said.Write(b)
}
func (w *words) String() string    { w.mu.Lock(); defer w.mu.Unlock(); return w.said.String() }
func (w *words) log() *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }

func TestAPortThatIsTaken(t *testing.T) {
	for _, taken := range []string{"127.0.0.1:8080", "127.0.0.1:8443"} {
		opened := map[string]net.Listener{}
		_, err := Listening{"127.0.0.1", 8443, 8080, "", ""}.open(func(address string) (net.Listener, error) {
			if address == taken {
				return nil, errors.New("in use")
			}
			opened[address] = testnet.Listen()
			return opened[address], nil
		}, 1, 1)
		if err != PortRefused {
			t.Errorf("%s: %v", taken, err)
		}
		for address, l := range opened {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second) // an open port that nobody serves lets a caller wait
			if _, err := testnet.Dial(ctx, "tcp", l.Addr().String()); err == nil || ctx.Err() != nil {
				t.Errorf("%s is taken, and %s stays open", taken, address)
			}
			cancel()
		}
	}
}

func TestTheBoundOfConnections(t *testing.T) {
	for files, want := range map[uint64]int{0: 1, 2: 1, 128: 42, 1024: 341, 1 << 20: 2000, 1<<64 - 1: 2000} {
		if got := callBound(files); got != want {
			t.Errorf("%d files: %d connections", files, got)
		}
	}
	for files, want := range map[uint64]int{0: 1, 128: 16, 1024: 64, 1<<64 - 1: 64} {
		if got := healthBound(files); got != want {
			t.Errorf("%d files: %d connections for health", files, got)
		}
	}
}

// Silent ones on healthPort hold up no call, and whoever asks there gives the
// place back at once, also if the connection could be used again.
func TestTheBoundOfHealth(t *testing.T) {
	t.Parallel()
	door, calls, health := Listening{"127.0.0.1", 8443, 8080, "", ""}.inMemory(t, 2)
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() {
		ended <- door.Serve(ctx, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), func() string { return "" }, func() {}, slog.New(slog.DiscardHandler))
	}()
	get := func(address string, want int) time.Duration {
		t.Helper()
		begun := time.Now()
		by := &http.Transport{DialContext: testnet.Dial}
		t.Cleanup(by.CloseIdleConnections) // so until then each keeps what it is given
		res, err := (&http.Client{Timeout: 10 * time.Second, Transport: by}).Get("http://" + address)
		if err != nil || res.StatusCode != want {
			t.Fatalf("%v after %s", err, time.Since(begun))
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return time.Since(begun)
	}
	for range 4 {
		if took := get(health+"/health/live", 200); took > time.Second {
			t.Errorf("health after %s", took)
		}
	}
	for range 2 {
		c, err := testnet.Dial(context.Background(), "tcp", health)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	if took := get(calls+"/x", 204); took > time.Second {
		t.Errorf("a call after %s", took)
	}
	if took := get(health+"/health/live", 200); took < 3*time.Second || took > 8*time.Second {
		t.Errorf("a place for health was free after %s; a silent one has five seconds", took)
	}
	stop()
	if err := <-ended; err != nil {
		t.Errorf("the end: %v", err)
	}
}

// Two that say nothing have every place on callPort. Health answers all the
// same, and a caller gets a place when the time of the silent ones is over.
func TestSilentConnectionsHoldUpNoHealth(t *testing.T) {
	t.Parallel()
	ca := testcerts.New(t)
	certificate, key := ca.Files("127.0.0.1")
	door, calls, health := Listening{"127.0.0.1", 8443, 8080, certificate, key}.inMemory(t, 2)
	ctx, stop := context.WithCancel(context.Background())
	ended, said := make(chan error, 1), &words{}
	go func() {
		ended <- door.Serve(ctx, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), func() string { return "" }, func() {}, said.log())
	}()
	for range 2 {
		c, err := testnet.Dial(context.Background(), "tcp", calls)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	begun := time.Now()
	by := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: testnet.Dial, DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{RootCAs: ca.Pool()}}}
	res, err := by.Get("http://" + health + "/health/ready")
	if err != nil || res.StatusCode != 200 || time.Since(begun) > time.Second {
		t.Errorf("health: %v after %s", err, time.Since(begun))
	}
	for range 3 { // each gives its place back
		if res, err = by.Get("https://" + calls + "/x"); err != nil || res.StatusCode != 204 {
			t.Fatalf("a call: %v after %s", err, time.Since(begun))
		}
	}
	if took := time.Since(begun); took < 4*time.Second || took > 8*time.Second {
		t.Errorf("a place was free after %s; a silent one has five seconds", took)
	}
	stop()
	if err := <-ended; err != nil {
		t.Errorf("the end: %v", err)
	}
	if got := said.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "reason=HANDSHAKE_FAILED count=2") || strings.Contains(got, "127.0.0.1") {
		t.Errorf("the log: %s", got)
	}
}

func TestTheWordsOfNetHTTP(t *testing.T) {
	said := &words{}
	e := &errorLog{log: said.log(), every: 100 * time.Millisecond}
	l := e.logger()
	for range 600 {
		l.Printf("http: TLS handshake error from 10.1.2.3:4: EOF")
	}
	l.Printf("http: panic serving 10.1.2.3:4: MARKED\ngoroutine 1")
	l.Printf("http: Accept error: MARKED; retrying in 5ms")
	l.Printf("MARKED")
	if said.String() != "" {
		t.Error("a line for each")
	}
	for end := time.Now().Add(2 * time.Second); said.String() == "" && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
	}
	e.tell() // all is said already
	got := said.String()
	for _, want := range []string{"HANDSHAKE_FAILED count=600", "CALL_BROKE_OFF count=1", "ACCEPT_FAILED count=1", "OTHER count=1"} {
		if !strings.Contains(got, "reason="+want+"\n") {
			t.Errorf("no %s", want)
		}
	}
	if strings.Count(got, "\n") != 4 || strings.Contains(got, "MARKED") || strings.Contains(got, "10.1.2.3") {
		t.Errorf("the log: %s", got)
	}
}

func TestCallsWithTLSAndHealthWithout(t *testing.T) {
	ca := testcerts.New(t)
	certificate, key := ca.Files("127.0.0.1", "planeon-test")
	door, calls, healthAt := Listening{"127.0.0.1", 8443, 8080, certificate, key}.inMemory(t, 9)
	var reached atomic.Int32
	var missing atomic.Value // what the program says is missing
	missing.Store("")
	stops, goOn := make(chan bool), make(chan bool)
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() {
		ended <- door.Serve(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached.Add(1)
			_, _ = io.WriteString(w, "called "+r.URL.Path)
		}), func() string { return missing.Load().(string) }, func() { close(stops); <-goOn }, slog.New(slog.DiscardHandler))
	}()
	health := "http://" + healthAt
	get := func(address string, c *tls.Config) (*http.Response, string, error) {
		by := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: testnet.Dial, TLSClientConfig: c, DisableKeepAlives: true, ForceAttemptHTTP2: true}}
		res, err := by.Get(address)
		if err != nil {
			return nil, "", err
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b), nil
	}
	// Somebody connects and says nothing. Nobody else waits for them.
	silent, err := testnet.Dial(context.Background(), "tcp", calls)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	begun := time.Now()
	res, said, err := get("https://"+calls+"/x", &tls.Config{RootCAs: ca.Pool()})
	if err != nil || said != "called /x" || res.TLS.Version != tls.VersionTLS13 || res.ProtoMajor != 1 || time.Since(begun) > 2*time.Second {
		t.Fatalf("%v %q after %s", err, said, time.Since(begun))
	}
	if _, _, err := get("https://"+calls+"/x", &tls.Config{RootCAs: ca.Pool(), ServerName: "planeon-test"}); err != nil {
		t.Errorf("by its name in the cluster: %v", err)
	}
	before := reached.Load()
	if res, said, err := get("http://"+calls+"/x", nil); err == nil && res.StatusCode != 400 {
		t.Errorf("plain http: %d %q", res.StatusCode, said)
	}
	if _, _, err := get("https://"+calls+"/x", &tls.Config{RootCAs: ca.Pool(), MaxVersion: tls.VersionTLS12}); err == nil {
		t.Error("TLS 1.2 was taken")
	}
	if reached.Load() != before {
		t.Error("a refused call reached the program")
	}
	asks := http.Client{Transport: &http.Transport{DialContext: testnet.Dial, DisableKeepAlives: true}}
	for _, c := range []struct {
		method, path string
		status       int
		said         string
	}{
		{"GET", "/health/live", 200, `{"status":"alive"}`}, {"GET", "/health/ready", 200, `{"status":"ready"}`},
		{"HEAD", "/health/ready", 405, ""}, {"POST", "/health/live", 405, ""},
		{"GET", "/health/ready?x", 404, ""}, {"GET", "/health", 404, ""}, {"GET", "/", 404, ""}, {"GET", "/x", 404, ""},
		{"POST", "/experience/v1/sessions", 404, ""},
	} {
		q, _ := http.NewRequest(c.method, health+c.path, nil)
		res, err := asks.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != c.status || string(b) != c.said {
			t.Errorf("%s %s: %d %q", c.method, c.path, res.StatusCode, b)
		}
	}
	if reached.Load() != before {
		t.Error("the health port leads into the program")
	}
	missing.Store("RECORD_NOT_WRITABLE")
	if res, said, err := get(health+"/health/ready", nil); err != nil || res.StatusCode != 503 || said != `{"status":"not_ready","reasonCode":"RECORD_NOT_WRITABLE"}` {
		t.Errorf("something is missing: %v %q", err, said)
	}
	if res, said, _ := get(health+"/health/live", nil); res == nil || res.StatusCode != 200 || said != `{"status":"alive"}` {
		t.Errorf("alive all the same: %q", said)
	}
	silent.Close() // the end waits a while for a new connection
	stop()
	<-stops
	if res, said, err := get(health+"/health/ready", nil); err != nil || res.StatusCode != 503 || said != `{"status":"not_ready","reasonCode":"STOPPING"}` {
		t.Errorf("while it stops: %v %q", err, said)
	}
	if _, said, _ := get(health+"/health/live", nil); said != `{"status":"alive"}` {
		t.Errorf("while it stops: %q", said)
	}
	close(goOn)
	if err := <-ended; err != nil {
		t.Errorf("the end: %v", err)
	}
}

func TestAddressesToCall(t *testing.T) {
	for _, c := range []struct {
		address             string
		path, trusted, good bool
	}{
		{"http://127.0.0.1:8466", false, false, true}, {"http://127.0.0.1:8463/token", true, false, true},
		{"https://planeon-policy-decision:8443", false, true, true}, {"https://signin.example.com:443/oauth/token", true, true, true},
		{"https://127.0.0.1:8466", false, true, true},
		{"https://planeon-policy-decision:8443", false, false, false}, // no CA is known
		{"http://127.0.0.1:8463/token", false, false, false}, {"http://planeon-policy-decision:8080", false, true, false},
		{"http://127.0.0.1.example.com:80", false, true, false}, {"http://localhost:80", false, true, false}, {"http://x@127.0.0.1:80", false, true, false},
		{"https://x@planeon-policy-decision:8443", false, true, false}, {"https://planeon-policy-decision", false, true, false},
		{"https://planeon-policy-decision:0", false, true, false}, {"https://planeon-policy-decision:", false, true, false},
		{"https://planeon-policy-decision:8443/", true, true, false}, {"https://planeon-policy-decision:8443?x", true, true, false},
		{"https://planeon-policy-decision:8443/%2e", true, true, false}, {"https://Planeon:8443", false, true, false},
		{"ftp://127.0.0.1:80", false, true, false}, {"https:127.0.0.1:80", false, true, false}, {"", false, true, false},
	} {
		if err := CallAddress(c.address, c.path, c.trusted); (err == nil) != c.good {
			t.Errorf("%q, path %t, trusted %t: %v", c.address, c.path, c.trusted, err)
		}
	}
}

func TestTheFileOfACA(t *testing.T) {
	ca, second := testcerts.New(t), testcerts.New(t)
	leaf, key := ca.Files("127.0.0.1")
	l, _ := os.ReadFile(leaf)
	k, _ := os.ReadFile(key)
	both := append(bytes.Clone(ca.PEM), second.PEM...)
	for name, c := range map[string]struct {
		data []byte
		most int
		good bool
	}{
		"one":                        {ca.PEM, 1, true},
		"two of a customer":          {both, 100, true},
		"two of ours":                {both, 1, false},
		"none":                       {nil, 1, false},
		"a certificate of a program": {l, 1, false},
		"a key":                      {k, 1, false},
		"a key behind it":            {append(bytes.Clone(ca.PEM), k...), 100, false},
		"cut off":                    {ca.PEM[:len(ca.PEM)-40], 1, false},
		"cut off, the second":        {append(bytes.Clone(ca.PEM), second.PEM[:100]...), 100, false},
		"empty lines around it":      {[]byte("\n" + string(ca.PEM) + "\n\n"), 1, true},
		"words before it":            {append([]byte("our CA\n"), ca.PEM...), 1, false},
		"words between":              {[]byte(string(ca.PEM) + "the second\n" + string(second.PEM)), 100, false},
		"words behind it":            {append(bytes.Clone(ca.PEM), "our CA\n"...), 1, false},
		"words in it":                {bytes.Replace(ca.PEM, []byte("-----\n"), []byte("-----\nName: ours\n\n"), 1), 1, false},
		"a damaged one before it":    {append(bytes.Replace(second.PEM, []byte("\nM"), []byte("\n*"), 1), ca.PEM...), 100, false},
		"a damaged key before it":    {append(bytes.Replace(k, []byte("\nM"), []byte("\n*"), 1), ca.PEM...), 100, false},
	} {
		if _, err := Trust(ca.File("ca.crt", c.data), c.most); (err == nil) != c.good {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Trust("/no/such/file", 1); err == nil {
		t.Error("a file that isn't there")
	}
	pool, err := Trust(ca.File("ca.crt", ca.PEM), 1)
	block, _ := os.ReadFile(leaf)
	pair, _ := tls.X509KeyPair(block, k)
	c, _ := x509.ParseCertificate(pair.Certificate[0])
	if _, verr := c.Verify(x509.VerifyOptions{Roots: pool, DNSName: "127.0.0.1"}); err != nil || verr != nil {
		t.Errorf("%v %v", err, verr)
	}
	if !strings.HasPrefix(File("/run/settings", "server/ca.crt"), "/run/settings/server/") || File("/run/settings", "/etc/ca.crt") != "/etc/ca.crt" || File("/run", "") != "" {
		t.Error("the place of a file")
	}
}
