package identity

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

var (
	b64 = base64.RawURLEncoding
	key = mustKey()
	now = time.Unix(1_800_000_000, 0)
)

func mustKey() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}

type m = map[string]any

func registry(change func(m)) []byte {
	iss := m{
		"issuer": "https://signin.test/tenant", "organizationId": "tenant.a",
		"allowedAlgorithms": []string{"RS256"}, "tenantClaim": "org", "tenantValue": "a",
		"clockSkewSeconds": 30, "maximumTokenLifetimeSeconds": 600,
		"audiences": m{"experience-gateway": "aud-gw", "orchestration-api": "aud-orch"},
		"clientIds": []string{"console"}, "tokenType": "at+jwt", "audiencesForPersonsOnly": true,
		"jwks": m{"keys": []any{m{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": b64.EncodeToString(key.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}},
	}
	if change != nil {
		change(iss)
	}
	b, _ := json.Marshal(m{"schemaVersion": "harness.planeon.ai/oidc-tenant-registry/v1alpha2", "issuers": []any{iss}})
	return b
}

func token(t *testing.T, change func(h, c m)) string {
	t.Helper()
	h := m{"alg": "RS256", "typ": "at+jwt", "kid": "k1"}
	c := m{"iss": "https://signin.test/tenant", "sub": "person-1", "aud": "aud-gw", "org": "a",
		"iat": now.Unix() - 10, "exp": now.Unix() + 300, "name": "never used"}
	if change != nil {
		change(h, c)
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	return sign(b64.EncodeToString(hb) + "." + b64.EncodeToString(cb))
}

func sign(part string) string {
	d := sha256.Sum256([]byte(part))
	s, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
	if err != nil {
		panic(err)
	}
	return part + "." + b64.EncodeToString(s)
}

func load(t *testing.T) *Registry {
	t.Helper()
	r, err := LoadRegistry(registry(nil))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestGoodToken(t *testing.T) {
	r := load(t)
	for name, change := range map[string]func(h, c m){
		"plain":                   nil,
		"typ in another case":     func(h, c m) { h["typ"] = "application/AT+JWT" },
		"stranger beside our aud": func(h, c m) { c["aud"] = []string{"stranger", "aud-gw", "aud-gw"} },
		"nbf before iat":          func(h, c m) { c["nbf"] = now.Unix() - 9999 },
		"iat inside allowance":    func(h, c m) { c["iat"] = now.Unix() + 30 },
	} {
		p, err := r.Check(token(t, change), "experience-gateway", now)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if p.Subject != "person-1" || p.OrganizationID != "tenant.a" || p.Issuer != "https://signin.test/tenant" ||
			!p.Expires.Equal(time.Unix(now.Unix()+300, 0)) {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

func TestRefusedToken(t *testing.T) {
	r := load(t)
	good := token(t, nil)
	parts := strings.Split(good, ".")
	other := mustKey()
	d := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	foreign, _ := rsa.SignPKCS1v15(rand.Reader, other, crypto.SHA256, d[:])
	for _, c := range []struct {
		name, token string
		want        Refusal
	}{
		{"empty", "", "TOKEN_MALFORMED"},
		{"two parts", parts[0] + "." + parts[1], "TOKEN_MALFORMED"},
		{"padding", parts[0] + "=." + parts[1] + "." + parts[2], "TOKEN_MALFORMED"},
		{"too long", good + strings.Repeat("A", 16384), "TOKEN_MALFORMED"},
		{"claim twice", sign(parts[0] + "." + b64.EncodeToString([]byte(`{"iss":"x","iss":"y"}`))), "TOKEN_MALFORMED"},
		{"no sub", token(t, func(h, c m) { delete(c, "sub") }), "TOKEN_MALFORMED"},
		{"sub with a blank", token(t, func(h, c m) { c["sub"] = "a b" }), "TOKEN_MALFORMED"},
		{"no tenant claim", token(t, func(h, c m) { delete(c, "org") }), "TOKEN_MALFORMED"},
		{"bound to a key", token(t, func(h, c m) { c["cnf"] = m{"jkt": "x"} }), "TOKEN_MALFORMED"},
		{"bound, but to nothing", token(t, func(h, c m) { c["cnf"] = nil }), "TOKEN_MALFORMED"},
		{"limited in its details", token(t, func(h, c m) { c["authorization_details"] = []any{m{"type": "x"}} }), "TOKEN_MALFORMED"},
		{"issuer", token(t, func(h, c m) { c["iss"] = "https://signin.test/Tenant" }), "ISSUER_UNKNOWN"},
		{"typ", token(t, func(h, c m) { h["typ"] = "JWT" }), "TOKEN_MALFORMED"},
		{"crit", token(t, func(h, c m) { h["crit"] = []string{"b64"} }), "TOKEN_MALFORMED"},
		{"alg none", token(t, func(h, c m) { h["alg"] = "none" }), "ALGORITHM_DENIED"},
		{"alg HS256", token(t, func(h, c m) { h["alg"] = "HS256" }), "ALGORITHM_DENIED"},
		{"kid", token(t, func(h, c m) { h["kid"] = "k2" }), "SIGNER_UNKNOWN"},
		{"foreign key", parts[0] + "." + parts[1] + "." + b64.EncodeToString(foreign), "SIGNATURE_INVALID"},
		{"no signature", parts[0] + "." + parts[1] + ".", "SIGNATURE_INVALID"},
		{"neighbour's aud", token(t, func(h, c m) { c["aud"] = "aud-orch" }), "AUDIENCE_MISMATCH"},
		{"two of ours", token(t, func(h, c m) { c["aud"] = []string{"aud-gw", "aud-orch"} }), "AUDIENCE_MISMATCH"},
		{"client id beside", token(t, func(h, c m) { c["aud"] = []string{"aud-gw", "console"} }), "AUDIENCE_MISMATCH"},
		{"empty aud", token(t, func(h, c m) { c["aud"] = []string{} }), "AUDIENCE_MISMATCH"},
		{"tenant", token(t, func(h, c m) { c["org"] = "b" }), "TENANT_MISMATCH"},
		{"exp no whole number", token(t, func(h, c m) { c["exp"] = 1.5 }), "TOKEN_LIFETIME_INVALID"},
		{"too long a life", token(t, func(h, c m) { c["exp"] = now.Unix() + 591 }), "TOKEN_LIFETIME_INVALID"},
		{"not yet", token(t, func(h, c m) { c["iat"] = now.Unix() + 31 }), "TOKEN_NOT_YET_VALID"},
		{"over", token(t, func(h, c m) { c["exp"] = now.Unix() }), "TOKEN_EXPIRED"},
	} {
		if _, err := r.Check(c.token, "experience-gateway", now); err != c.want {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := r.Check(good, "no-such-service", now); err == nil {
		t.Error("a service without an audience was served")
	}
}

func TestRegistryRefused(t *testing.T) {
	for name, change := range map[string]func(m){
		"unknown member":        func(i m) { i["x"] = 1 },
		"missing member":        func(i m) { delete(i, "tenantValue") },
		"persons only is false": func(i m) { i["audiencesForPersonsOnly"] = false },
		"no key":                func(i m) { i["jwks"] = m{"keys": []any{}} },
		"alg that is not built": func(i m) { i["allowedAlgorithms"] = []string{"HS256"} },
		"life above 3,600":      func(i m) { i["maximumTokenLifetimeSeconds"] = 3601 },
		"allowance above 120":   func(i m) { i["clockSkewSeconds"] = 121 },
		"same audience twice":   func(i m) { i["audiences"] = m{"experience-gateway": "a", "orchestration-api": "a"} },
		"audience is a client":  func(i m) { i["clientIds"] = []string{"aud-gw"} },
		"two algorithms":        func(i m) { i["allowedAlgorithms"] = []string{"RS256", "ES256"} },
		"issuer with a query":   func(i m) { i["issuer"] = "https://signin.test/tenant?x" },
		"issuer with a name":    func(i m) { i["issuer"] = "https://person" + "@signin.test/tenant" },
		"tenant claim is sub":   func(i m) { i["tenantClaim"] = "sub" },
		"service unknown":       func(i m) { i["audiences"] = m{"experience-gateway": "a", "no-such-service": "b"} },
		"beside the keys":       func(i m) { i["jwks"].(m)["x"] = 1 },
		"key with more":         func(i m) { firstKey(i)["x5t"] = "x" },
		"key without use":       func(i m) { delete(firstKey(i), "use") },
		"key to encrypt":        func(i m) { firstKey(i)["use"] = "enc" },
		"key of another kind": func(i m) {
			i["jwks"].(m)["keys"] = []any{firstKey(i), m{"kty": "EC", "kid": "k2", "use": "sig", "alg": "ES256", "crv": "P-256", "x": "x", "y": "y"}}
		},
		"modulus after a zero": func(i m) { firstKey(i)["n"] = b64.EncodeToString(append([]byte{0}, key.N.Bytes()...)) },
	} {
		if _, err := LoadRegistry(registry(change)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func firstKey(i m) m { return i["jwks"].(m)["keys"].([]any)[0].(m) }

// The contract sets no form for these names, so none that it allows is refused.
func TestRegistryTakesTheContractsNames(t *testing.T) {
	if _, err := LoadRegistry(registry(func(i m) {
		i["audiences"], i["clientIds"], firstKey(i)["kid"] = m{"experience-gateway": "our gateway"}, []string{"the page"}, "key 1"
	})); err != nil {
		t.Error(err)
	}
}

func TestRegistryHasOneForm(t *testing.T) {
	good := string(registry(nil))
	for _, other := range []string{"v1alpha2", "harness.planeon.ai/oidc-tenant-registry/v1alpha1", ""} {
		if _, err := LoadRegistry([]byte(strings.Replace(good, "harness.planeon.ai/oidc-tenant-registry/v1alpha2", other, 1))); err == nil {
			t.Errorf("the form %q is taken", other)
		}
	}
}

func TestTheSizeOfTheRegistry(t *testing.T) {
	good := registry(nil)
	for size, want := range map[int]bool{maxRegistry: true, maxRegistry + 1: false} {
		if _, err := LoadRegistry(append(bytes.Clone(good), bytes.Repeat([]byte(" "), size-len(good))...)); (err == nil) != want {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
}

func TestAnOrganizationHasOneSignInService(t *testing.T) {
	for second, good := range map[string]bool{"tenant.b": true, "tenant.a": false} {
		var one, two m
		_ = json.Unmarshal(registry(nil), &one)
		_ = json.Unmarshal(registry(func(i m) { i["issuer"], i["organizationId"] = "https://signin.test/other", second }), &two)
		one["issuers"] = append(one["issuers"].([]any), two["issuers"].([]any)...)
		b, _ := json.Marshal(one)
		if _, err := LoadRegistry(b); (err == nil) != good {
			t.Errorf("a second service, for %s: %v", second, err)
		}
	}
}

func TestShortID(t *testing.T) {
	p := Person{OrganizationID: "tenant.a", Issuer: "https://signin.test/tenant", Subject: "pérson-1"}
	d := sha256.Sum256([]byte(`["tenant.a","https://signin.test/tenant","pérson-1"]`))
	const digits = "0123456789abcdef"
	want := "person."
	for _, b := range d {
		want += string(digits[b>>4]) + string(digits[b&15])
	}
	if got := p.ShortID(); got != want {
		t.Fatalf("%s, want %s", got, want)
	}
}
