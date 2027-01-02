package testsignin

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"planeon/runtime/internal/identity"
	"planeon/runtime/internal/testnet"
)

const verifier = "a-verifier-that-is-made-up-and-forty-three-long"

// No test of this package needs a port.
func TestMain(tests *testing.M) {
	testnet.Use()
	os.Exit(tests.Run())
}

func options() Options {
	return Options{
		Issuer: "https://127.0.0.1:1/tenant", OrganizationID: "tenant.a", TenantClaim: "org", TenantValue: "a",
		ClientID: "console", RedirectURIs: []string{"http://127.0.0.1:1/signin/return"},
		Audiences:    map[string]string{"experience-gateway": "aud-gw", "orchestration-api": "aud-orch"},
		FirstService: "experience-gateway", ExchangeClientID: "gw", ExchangeSecret: "s:%+é",
		Scopes: map[string]string{"tasks": "orchestration-api"},
		People: []Person{{"person-ada", "Ada"}, {"person-bob", "Bob"}}, Lifetime: 5 * time.Minute, Now: time.Now,
	}
}

func start(t *testing.T) (*httptest.Server, *identity.Registry) {
	t.Helper()
	s, err := New(options())
	if err != nil {
		t.Fatal(err)
	}
	reg, err := identity.LoadRegistry(s.RegistryJSON())
	if err != nil {
		t.Fatal(err)
	}
	srv := testnet.NewServer(s)
	t.Cleanup(srv.Close)
	return srv, reg
}

func authorizeForm() url.Values {
	d := sha256.Sum256([]byte(verifier))
	return url.Values{"response_type": {"code"}, "client_id": {"console"}, "state": {"st"}, "nonce": {"no"},
		"redirect_uri":   {"http://127.0.0.1:1/signin/return"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(d[:])}, "code_challenge_method": {"S256"}}
}

func post(t *testing.T, u string, f url.Values, user, pass string) (*http.Response, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", u, strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(url.QueryEscape(user), url.QueryEscape(pass))
	}
	c := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return res, m
}

func code(t *testing.T, srv string) string {
	t.Helper()
	f := authorizeForm()
	f.Set("person", "person-ada")
	res, _ := post(t, srv+"/authorize", f, "", "")
	u, err := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != 302 || err != nil || u.Query().Get("state") != "st" || u.Query().Get("code") == "" {
		t.Fatalf("authorize: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	return u.Query().Get("code")
}

func codeForm(c string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {"console"}, "code": {c},
		"redirect_uri": {"http://127.0.0.1:1/signin/return"}, "code_verifier": {verifier}}
}

func TestPageShowsThePeople(t *testing.T) {
	srv, _ := start(t)
	res, err := http.Get(srv.URL + "/authorize?" + authorizeForm().Encode())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(b), "Ada") || !strings.Contains(string(b), "FOR TESTS ONLY") {
		t.Fatalf("%d %s", res.StatusCode, b)
	}
}

func TestSignInAndExchange(t *testing.T) {
	srv, reg := start(t)
	c := code(t, srv.URL)
	res, m := post(t, srv.URL+"/token", codeForm(c), "", "")
	tok, _ := m["access_token"].(string)
	p, err := reg.Check(tok, "experience-gateway", time.Now())
	if res.StatusCode != 200 || err != nil || p.Subject != "person-ada" || m["id_token"] == nil {
		t.Fatalf("%d %v %+v", res.StatusCode, err, p)
	}
	if res, _ := post(t, srv.URL+"/token", codeForm(c), "", ""); res.StatusCode != 400 {
		t.Errorf("a code used twice: %d", res.StatusCode)
	}
	ex := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {tok},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:access_token"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "scope": {"tasks"}}
	res, m = post(t, srv.URL+"/token", ex, "gw", "s:%+é")
	next, _ := m["access_token"].(string)
	q, err := reg.Check(next, "orchestration-api", time.Now())
	if res.StatusCode != 200 || err != nil || q.ShortID() != p.ShortID() || q.Expires.After(p.Expires) {
		t.Fatalf("exchange: %d %v %+v", res.StatusCode, err, q)
	}
	if res, _ := post(t, srv.URL+"/token", ex, "gw", "wrong"); res.StatusCode != 401 {
		t.Errorf("wrong secret: %d", res.StatusCode)
	}
	ex.Set("scope", "other")
	if res, _ := post(t, srv.URL+"/token", ex, "gw", "s:%+é"); res.StatusCode != 400 {
		t.Errorf("unknown scope: %d", res.StatusCode)
	}
}

func TestSignInRefused(t *testing.T) {
	srv, _ := start(t)
	for name, change := range map[string]func(url.Values){
		"another return address": func(f url.Values) { f.Set("redirect_uri", "http://127.0.0.1:2/") },
		"another client":         func(f url.Values) { f.Set("client_id", "x") },
		"plain challenge":        func(f url.Values) { f.Set("code_challenge_method", "plain") },
		"unknown person":         func(f url.Values) { f.Set("person", "person-eve") },
	} {
		f := authorizeForm()
		f.Set("person", "person-ada")
		change(f)
		if res, _ := post(t, srv.URL+"/authorize", f, "", ""); res.StatusCode != 400 {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	f := codeForm(code(t, srv.URL))
	f.Set("code_verifier", "another")
	if res, _ := post(t, srv.URL+"/token", f, "", ""); res.StatusCode != 400 {
		t.Errorf("wrong verifier: %d", res.StatusCode)
	}
}

// Whoever is given a token or a registry of this service can see what it is.
func TestItSaysThatItIsForTests(t *testing.T) {
	srv, _ := start(t)
	_, m := post(t, srv.URL+"/token", codeForm(code(t, srv.URL)), "", "")
	tok, _ := m["access_token"].(string)
	b, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok+"..", ".")[1])
	var claims map[string]any
	_ = json.Unmarshal(b, &claims)
	if id, _ := claims["jti"].(string); !strings.HasPrefix(id, "for-tests-only.") {
		t.Errorf("the token's id is %q", id)
	}
	for name, change := range map[string]func(*Options){
		"a real issuer":         func(o *Options) { o.Issuer = "https://signin.example.com/tenant" },
		"a name like ours":      func(o *Options) { o.Issuer = "https://127.0.0.1.example.com/tenant" },
		"ours as the user name": func(o *Options) { o.Issuer = "https://127.0.0.1" + "@example.com/tenant" },
		"a real way back":       func(o *Options) { o.RedirectURIs = append(o.RedirectURIs, "https://console.example.com/signin/return") },
	} {
		o := options()
		change(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}
