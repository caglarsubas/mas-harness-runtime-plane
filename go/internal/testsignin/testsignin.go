// Package testsignin is a sign-in service FOR TESTS ONLY. It asks for no
// password: whoever reaches it picks one of the invented people. It is never
// part of a release, and its program listens on this machine alone.
package testsignin

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"planeon/runtime/internal/identity"
)

const (
	accessType = "urn:ietf:params:oauth:token-type:access_token"
	exchange   = "urn:ietf:params:oauth:grant-type:token-exchange"
	keyID      = "test-1"
	codeLife   = time.Minute
)

var b64 = base64.RawURLEncoding

// Person is one invented person.
type Person struct{ Subject, Name string }

// Options say what the service knows.
type Options struct {
	Issuer, OrganizationID, TenantClaim, TenantValue string
	ClientID                                         string
	RedirectURIs                                     []string
	Audiences                                        map[string]string // service -> audience
	FirstService                                     string            // the service that a signed-in person's token names
	ExchangeClientID, ExchangeSecret                 string
	Scopes                                           map[string]string // scope -> service
	People                                           []Person
	Lifetime                                         time.Duration
	Now                                              func() time.Time
	Key                                              *rsa.PrivateKey // nil: a fresh one
}

type grant struct {
	person, redirect, challenge, nonce string
	until                              time.Time
}

// Service answers /authorize, /token, /jwks.json and /registry.json.
type Service struct {
	o        Options
	key      *rsa.PrivateKey
	registry *identity.Registry
	mux      *http.ServeMux
	mu       sync.Mutex
	codes    map[string]grant
}

// New makes the service.
func New(o Options) (*Service, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if len(o.People) == 0 || o.ExchangeSecret == "" || o.Audiences[o.FirstService] == "" {
		return nil, errors.New("test sign-in: people, secret or first service is missing")
	}
	for _, a := range append([]string{o.Issuer}, o.RedirectURIs...) { // so a registry of this service says itself that it is for tests
		if u, err := url.Parse(a); err != nil || u.Hostname() != "127.0.0.1" {
			return nil, errors.New("test sign-in: for tests only, so the issuer and each way back stand on 127.0.0.1")
		}
	}
	var err error
	if o.Key == nil {
		if o.Key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			return nil, err
		}
	}
	s := &Service{o: o, key: o.Key, codes: map[string]grant{}, mux: http.NewServeMux()}
	if s.registry, err = identity.LoadRegistry(s.RegistryJSON()); err != nil {
		return nil, err
	}
	s.mux.HandleFunc("GET /authorize", s.page)
	s.mux.HandleFunc("POST /authorize", s.pick)
	s.mux.HandleFunc("POST /token", s.token)
	for _, p := range []string{"GET /jwks.json", "GET /jwks"} {
		s.mux.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, s.keys()) })
	}
	s.mux.HandleFunc("GET /registry.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.RegistryJSON())
	})
	s.mux.HandleFunc("GET /health/ready", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, map[string]string{"status": "ok", "program": "test-signin"})
	})
	return s, nil
}

func (s *Service) keys() any {
	return map[string]any{"keys": []any{map[string]string{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": keyID,
		"n": b64.EncodeToString(s.key.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(s.key.E)).Bytes())}}}
}

// KeysJSON is the public key as a JWKS file.
func (s *Service) KeysJSON() []byte {
	b, _ := json.Marshal(s.keys())
	return b
}

// RegistryJSON is the tenant's registry that fits this service.
func (s *Service) RegistryJSON() []byte {
	b, _ := json.Marshal(map[string]any{"schemaVersion": identity.RegistryForm, "issuers": []any{map[string]any{
		"issuer": s.o.Issuer, "organizationId": s.o.OrganizationID, "allowedAlgorithms": []string{"RS256"},
		"tenantClaim": s.o.TenantClaim, "tenantValue": s.o.TenantValue, "clockSkewSeconds": 5,
		"maximumTokenLifetimeSeconds": int(max(s.o.Lifetime, time.Minute) / time.Second), "jwks": s.keys(), "audiences": s.o.Audiences,
		"clientIds": []string{s.o.ClientID}, "tokenType": "JWT", "audiencesForPersonsOnly": true}}})
	return b
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	w.Header().Set("Cache-Control", "no-store")
	s.mux.ServeHTTP(w, r)
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, word string) {
	reply(w, status, map[string]string{"error": word})
}

// asked checks the browser's request. A wrong one never leads to a redirect.
func (s *Service) asked(f url.Values) bool {
	d, err := b64.DecodeString(f.Get("code_challenge"))
	return f.Get("response_type") == "code" && f.Get("client_id") == s.o.ClientID && slices.Contains(s.o.RedirectURIs, f.Get("redirect_uri")) &&
		f.Get("code_challenge_method") == "S256" && err == nil && len(d) == sha256.Size
}

var pageForm = template.Must(template.New("").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Test sign-in</title>
<h1>Test sign-in</h1><p>FOR TESTS ONLY. No password is asked. Sign in as:</p>
<form method="post" action="/authorize">{{range $k, $v := .Fields}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}
{{range .People}}<p><button name="person" value="{{.Subject}}">{{.Name}}</button></p>{{end}}</form></html>
`))

func (s *Service) page(w http.ResponseWriter, r *http.Request) {
	f := r.URL.Query()
	if !s.asked(f) {
		refuse(w, 400, "invalid_request")
		return
	}
	fields := map[string]string{}
	for _, k := range []string{"response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state", "nonce", "scope"} {
		fields[k] = f.Get(k)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	_ = pageForm.Execute(w, map[string]any{"Fields": fields, "People": s.o.People})
}

func (s *Service) pick(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil || !s.asked(r.PostForm) ||
		!slices.ContainsFunc(s.o.People, func(p Person) bool { return p.Subject == r.PostForm.Get("person") }) {
		refuse(w, 400, "invalid_request")
		return
	}
	f, code, now := r.PostForm, rand.Text(), s.o.Now()
	s.mu.Lock()
	for k, g := range s.codes {
		if !now.Before(g.until) {
			delete(s.codes, k)
		}
	}
	s.codes[code] = grant{f.Get("person"), f.Get("redirect_uri"), f.Get("code_challenge"), f.Get("nonce"), now.Add(codeLife)}
	s.mu.Unlock()
	to, _ := url.Parse(f.Get("redirect_uri"))
	q := to.Query()
	q.Set("code", code)
	if f.Get("state") != "" {
		q.Set("state", f.Get("state"))
	}
	to.RawQuery = q.Encode()
	w.Header().Set("Location", to.String())
	w.WriteHeader(http.StatusFound)
}

func (s *Service) sign(typ string, claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": typ, "kid": keyID})
	c, _ := json.Marshal(claims)
	part := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	d := sha256.Sum256([]byte(part))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, d[:])
	if err != nil {
		panic(err)
	}
	return part + "." + b64.EncodeToString(sig)
}

func (s *Service) access(person, service string, until time.Time) string {
	return s.sign("JWT", map[string]any{"iss": s.o.Issuer, "sub": person, "aud": s.o.Audiences[service], s.o.TenantClaim: s.o.TenantValue,
		"iat": s.o.Now().Unix(), "nbf": s.o.Now().Unix(), "exp": until.Unix(), "jti": "for-tests-only." + rand.Text()}) // the mark stands here, where no service reads it
}

func (s *Service) token(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil {
		refuse(w, 400, "invalid_request")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		s.redeem(w, r.PostForm)
	case exchange:
		s.exchange(w, r)
	default:
		refuse(w, 400, "unsupported_grant_type")
	}
}

func (s *Service) redeem(w http.ResponseWriter, f url.Values) {
	s.mu.Lock()
	g, ok := s.codes[f.Get("code")]
	delete(s.codes, f.Get("code"))
	s.mu.Unlock()
	d := sha256.Sum256([]byte(f.Get("code_verifier")))
	if now := s.o.Now(); !ok || !now.Before(g.until) || f.Get("client_id") != s.o.ClientID || f.Get("redirect_uri") != g.redirect ||
		subtle.ConstantTimeCompare([]byte(b64.EncodeToString(d[:])), []byte(g.challenge)) != 1 {
		refuse(w, 400, "invalid_grant")
		return
	}
	until := s.o.Now().Add(s.o.Lifetime)
	id := map[string]any{"iss": s.o.Issuer, "sub": g.person, "aud": s.o.ClientID, s.o.TenantClaim: s.o.TenantValue,
		"iat": s.o.Now().Unix(), "exp": until.Unix()}
	if g.nonce != "" {
		id["nonce"] = g.nonce
	}
	reply(w, 200, map[string]any{"access_token": s.access(g.person, s.o.FirstService, until), "token_type": "Bearer",
		"expires_in": int(s.o.Lifetime / time.Second), "id_token": s.sign("JWT", id)})
}

// exchange gives a listed client a person's token for one next service (RFC 8693).
func (s *Service) exchange(w http.ResponseWriter, r *http.Request) {
	user, pass, ok := r.BasicAuth()
	user, err1 := url.QueryUnescape(user)
	pass, err2 := url.QueryUnescape(pass)
	if !ok || err1 != nil || err2 != nil || user != s.o.ExchangeClientID || subtle.ConstantTimeCompare([]byte(pass), []byte(s.o.ExchangeSecret)) != 1 {
		refuse(w, 401, "invalid_client")
		return
	}
	f := r.PostForm
	service := s.o.Scopes[f.Get("scope")]
	if service == "" {
		refuse(w, 400, "invalid_scope")
		return
	}
	p, err := s.registry.Check(f.Get("subject_token"), s.o.FirstService, s.o.Now())
	if err != nil || f.Get("subject_token_type") != accessType || f.Get("requested_token_type") != accessType {
		refuse(w, 400, "invalid_request")
		return
	}
	reply(w, 200, map[string]any{"access_token": s.access(p.Subject, service, p.Expires), "token_type": "Bearer",
		"issued_token_type": accessType, "expires_in": int(p.Expires.Sub(s.o.Now()) / time.Second)})
}
