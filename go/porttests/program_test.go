//go:build ports

// Package porttests holds what only a real port can show: the running program
// itself. The official check gives no port, so it does not run these tests:
//
//	go test -tags ports ./porttests
package porttests

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"planeon/runtime/internal/program"
	"planeon/runtime/internal/testcerts"
	"planeon/runtime/internal/testfolder"
)

type m = map[string]any

var gateway string // the built program

func TestMain(tests *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "porttests")
		if err != nil {
			panic(err)
		}
		defer os.RemoveAll(dir)
		gateway = filepath.Join(dir, "gateway")
		if said, err := exec.Command("go", "build", "-o", gateway, "planeon/runtime/gateway").CombinedOutput(); err != nil {
			panic(string(said))
		}
		return tests.Run()
	}())
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// start runs the program on a settings folder. end asks it to stop and gives its end code.
func start(t *testing.T, dir string) (end func() int) {
	t.Helper()
	c := exec.Command(gateway)
	c.Env = append(os.Environ(), "PLANEON_SETTINGS_DIR="+dir)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = c.Wait(); close(ended) }()
	end = func() int {
		_ = c.Process.Signal(syscall.SIGTERM)
		select {
		case <-ended:
		case <-time.After(15 * time.Second):
			_ = c.Process.Kill()
			<-ended
			t.Error("it doesn't stop")
		}
		return c.ProcessState.ExitCode()
	}
	t.Cleanup(func() { end() })
	return end
}

func TestTheProgramServesOverTLS(t *testing.T) {
	ca := testcerts.New(t)
	calls, health := freePort(t), freePort(t)
	dir := testfolder.New(t, ca, func(s m) { s["callPort"], s["healthPort"] = calls, health })
	end := start(t, dir)
	get := func(address string, newest uint16) (int, string) {
		by := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MaxVersion: newest}}}
		res, err := by.Get(address)
		if err != nil {
			return 0, err.Error()
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	at := "http://127.0.0.1:" + strconv.Itoa(health) + "/health/ready"
	for i := 0; i < 250; i++ {
		if st, _ := get(at, 0); st == 200 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st, said := get(at, 0); st != 200 || said != `{"status":"ready"}` {
		t.Errorf("health: %d %s", st, said)
	}
	if st, err := os.Lstat(filepath.Join(dir, "records/questions")); err != nil || st.Mode() != 0o600 || st.Size() != 0 {
		t.Errorf("the record: %v %v", st, err)
	}
	call := "127.0.0.1:" + strconv.Itoa(calls) + "/experience/v1/sessions/session.1"
	if st, said := get("https://"+call, 0); st != 401 || !strings.Contains(said, "UNAUTHENTICATED") {
		t.Errorf("a call: %d %s", st, said)
	}
	if st, said := get("http://"+call, 0); st != 0 && st != 400 || strings.Contains(said, "UNAUTHENTICATED") {
		t.Errorf("plain http: %d %s", st, said)
	}
	if st, _ := get("https://"+call, tls.VersionTLS12); st != 0 {
		t.Errorf("TLS 1.2: %d", st)
	}
	if code := end(); code != 0 {
		t.Errorf("the end: %d", code)
	}
}

func TestATakenPortIsNoWrongSetting(t *testing.T) {
	taken, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	health := freePort(t)
	l := program.Listening{Address: "127.0.0.1", CallPort: taken.Addr().(*net.TCPAddr).Port, HealthPort: health}
	if _, err := l.Open(); err != program.PortRefused {
		t.Errorf("%v", err)
	}
	again, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(health))
	if err != nil {
		t.Fatal("the health port stayed open")
	}
	again.Close()
}

// Each of the two CAs is believed in its own place: the sign-in service has the
// customer's, policy-decision has the installation's.
func TestEachCAInItsOwnPlace(t *testing.T) {
	ours, theirs, service := testcerts.New(t), testcerts.New(t), testfolder.SignIn(t)
	var exchanged, asked atomic.Int32
	serve := func(ca *testcerts.CA, h http.HandlerFunc) *httptest.Server {
		s := httptest.NewUnstartedServer(h)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{ca.Pair("127.0.0.1")}}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	customer := serve(theirs, func(w http.ResponseWriter, r *http.Request) {
		if _, _, ours := r.BasicAuth(); ours {
			exchanged.Add(1)
		}
		service.ServeHTTP(w, r)
	})
	policy := serve(ours, func(w http.ResponseWriter, r *http.Request) { asked.Add(1); w.WriteHeader(500) })

	// Sign in as the page does.
	by := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: theirs.Pool()}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	verifier, back := strings.Repeat("v", 43), "http://127.0.0.1:1/signin/return"
	d := sha256.Sum256([]byte(verifier))
	res, err := by.PostForm(customer.URL+"/authorize", url.Values{"response_type": {"code"}, "client_id": {"console"}, "state": {"st"}, "redirect_uri": {back},
		"person": {"person-ada"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(d[:])}, "code_challenge_method": {"S256"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	to, _ := url.Parse(res.Header.Get("Location"))
	if res, err = by.PostForm(customer.URL+"/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"console"},
		"code": {to.Query().Get("code")}, "redirect_uri": {back}, "code_verifier": {verifier}}); err != nil {
		t.Fatal(err)
	}
	var token struct {
		Access string `json:"access_token"`
	}
	_ = json.NewDecoder(res.Body).Decode(&token)
	res.Body.Close()

	calls := freePort(t)
	dir := testfolder.With(t, ours, service, func(s m) {
		s["callPort"], s["healthPort"] = calls, freePort(t)
		s["exchangeAddress"], s["policyAddress"], s["signInCaFile"] = customer.URL+"/token", policy.URL, "server/customer.crt"
	})
	if err := os.WriteFile(filepath.Join(dir, "server/customer.crt"), theirs.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	start(t, dir)
	page := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ours.Pool()}, DisableKeepAlives: true}}
	call := func(method, path, key, body string) (*http.Response, error) {
		q, _ := http.NewRequest(method, "https://127.0.0.1:"+strconv.Itoa(calls)+"/experience/v1/sessions"+path, strings.NewReader(body))
		q.Header.Set("Authorization", "Bearer "+token.Access)
		if key != "" {
			q.Header.Set("Idempotency-Key", key)
			q.Header.Set("Content-Type", "application/json")
		}
		return page.Do(q)
	}
	for i := 0; i < 100; i++ {
		if res, err = call("POST", "", "open-session-key-1", `{"routeId":"answer.general"}`); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	var session struct {
		ID string `json:"sessionId"`
	}
	_ = json.NewDecoder(res.Body).Decode(&session)
	res.Body.Close()
	if res, err = call("GET", "/"+session.ID+"/events", "", ""); err != nil || res.StatusCode != 200 {
		t.Fatalf("the stream: %v", err)
	}
	for lines := bufio.NewScanner(res.Body); lines.Scan() && !strings.Contains(lines.Text(), "notice.delivered"); {
	}
	res.Body.Close()
	if res, err = call("POST", "/"+session.ID+"/tasks", "question-key-0001", `{"text":"x"}`); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 503 || exchanged.Load() != 1 || asked.Load() != 1 {
		t.Errorf("%d, the sign-in service reached %d times, policy-decision %d times", res.StatusCode, exchanged.Load(), asked.Load())
	}
}
