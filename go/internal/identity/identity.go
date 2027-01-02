// Package identity checks a person's access token against the tenant's
// registry, by the rows T1 to T18 of the access-token contract, in their
// order. Row T19 (one jti, one user) is not built. RS256 is the one algorithm.
package identity

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"planeon/runtime/internal/strict"
)

// Refusal is the closed name of a refused token. It goes to the log only.
type Refusal string

func (r Refusal) Error() string { return string(r) }

// The names of the contract's rows.
const (
	Malformed    Refusal = "TOKEN_MALFORMED"
	Issuer       Refusal = "ISSUER_UNKNOWN"
	Algorithm    Refusal = "ALGORITHM_DENIED"
	Signer       Refusal = "SIGNER_UNKNOWN"
	Signature    Refusal = "SIGNATURE_INVALID"
	Audience     Refusal = "AUDIENCE_MISMATCH"
	Tenant       Refusal = "TENANT_MISMATCH"
	Lifetime     Refusal = "TOKEN_LIFETIME_INVALID"
	NotYet       Refusal = "TOKEN_NOT_YET_VALID"
	Expired      Refusal = "TOKEN_EXPIRED"
	maxToken             = 16384
	maxHeader            = 4096
	maxClaims            = 8192
	algorithmRSA         = "RS256"
)

// Person is who a checked token speaks for.
type Person struct {
	OrganizationID, Issuer, Subject string
	Expires                         time.Time
}

// ShortID is the name under which other services know a person.
func (p Person) ShortID() string {
	d := sha256.Sum256(strict.CanonicalList(p.OrganizationID, p.Issuer, p.Subject))
	return "person." + hex.EncodeToString(d[:])
}

type issuer struct {
	name, organization, tokenType, claim, value string
	skew, life                                  int64
	keys                                        map[string]*rsa.PublicKey
	audiences                                   map[string]string // service -> audience
	ours                                        map[string]bool   // audiences and client ids
}

// Registry holds the sign-in service of each organization: one, never two.
type Registry struct{ issuers map[string]*issuer }

// maxRegistry is the contract's bound for the file, in bytes.
const maxRegistry = 1 << 20

var b64url = base64.RawURLEncoding.Strict()

// RegistryForm is the one form of the registry that the access-token contract
// has. Every service reads the same file, so what loads here is no more than
// what the contract allows; it is less in two points: RS256 is the one
// algorithm, and a key's exponent has 4 bytes at most.
const RegistryForm = "harness.planeon.ai/oidc-tenant-registry/v1alpha2"

var (
	issuerForm = regexp.MustCompile(`^https://[A-Za-z0-9._-]+(:[0-9]{1,5})?(/[!"$->@-~]*)?$`)
	// standard claims say something else: none of them can be the tenant's.
	standard = set("iss aud sub iat nbf exp jti")
	services = set(`bundle-verifier otel-collector operator policy-decision sandbox-runner fleet-sync-agent guardrail-service
		usage-ledger governance-service domain-service registry-service inference-api connector-controller memory-service
		control-web ingest-worker retrieval-service protocol-gateway evidence-service profile-compiler-worker index-worker
		orchestration-api decision-service assurance-worker tool-broker orchestration-worker ai-gateway experience-gateway`)
)

func set(names string) map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(names) {
		m[n] = true
	}
	return m
}

func text(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok && s != ""
}

// decode refuses line ends too, which the standard decoder skips.
func decode(s string) ([]byte, bool) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, false
	}
	b, err := b64url.DecodeString(s)
	return b, err == nil
}

func name(v any) (string, bool) {
	s, ok := v.(string)
	if !ok || s == "" || utf8.RuneCountInString(s) > 200 {
		return "", false
	}
	for _, c := range s {
		if unicode.IsSpace(c) || unicode.IsControl(c) {
			return "", false
		}
	}
	return s, true
}

func members(m map[string]any, names ...string) bool {
	if len(m) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return false
		}
	}
	return true
}

func texts(v any) ([]string, bool) {
	l, ok := v.([]any)
	if !ok || len(l) == 0 {
		return nil, false
	}
	var out []string
	for _, x := range l {
		s, ok := text(x)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// LoadRegistry reads the registry file.
func LoadRegistry(b []byte) (*Registry, error) {
	bad := func(what string) (*Registry, error) { return nil, errors.New("registry refused: " + what) }
	if len(b) > maxRegistry {
		return bad("size")
	}
	top, err := strict.Object(b)
	if err != nil || !members(top, "schemaVersion", "issuers") || top["schemaVersion"] != RegistryForm {
		return bad("form")
	}
	list, ok := top["issuers"].([]any)
	if !ok || len(list) == 0 {
		return bad("issuers")
	}
	r, organizations := &Registry{issuers: map[string]*issuer{}}, map[string]bool{}
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok || !members(m, "issuer", "organizationId", "allowedAlgorithms", "tenantClaim", "tenantValue", "clockSkewSeconds",
			"maximumTokenLifetimeSeconds", "jwks", "audiences", "clientIds", "tokenType", "audiencesForPersonsOnly") {
			return bad("members of an issuer")
		}
		i := &issuer{keys: map[string]*rsa.PublicKey{}, audiences: map[string]string{}, ours: map[string]bool{}}
		for to, member := range map[*string]string{&i.name: "issuer", &i.organization: "organizationId", &i.claim: "tenantClaim", &i.value: "tenantValue"} {
			if *to, ok = name(m[member]); !ok {
				return bad(member)
			}
		}
		if !issuerForm.MatchString(i.name) {
			return bad("issuer")
		}
		if standard[i.claim] {
			return bad("tenantClaim")
		}
		if r.issuers[i.name] != nil {
			return bad("an issuer stands twice")
		}
		if organizations[i.organization] {
			return bad("an organization has two sign-in services")
		}
		organizations[i.organization] = true
		if algs, ok := texts(m["allowedAlgorithms"]); !ok || len(algs) != 1 || algs[0] != algorithmRSA {
			return bad("allowedAlgorithms: RS256 alone is built")
		}
		if i.tokenType, _ = m["tokenType"].(string); i.tokenType != "at+jwt" && i.tokenType != "JWT" {
			return bad("tokenType")
		}
		if m["audiencesForPersonsOnly"] != true {
			return bad("audiencesForPersonsOnly")
		}
		if i.skew, ok = strict.Whole(m["clockSkewSeconds"]); !ok || i.skew > 120 {
			return bad("clockSkewSeconds")
		}
		if i.life, ok = strict.Whole(m["maximumTokenLifetimeSeconds"]); !ok || i.life < 60 || i.life > 3600 {
			return bad("maximumTokenLifetimeSeconds")
		}
		auds, _ := m["audiences"].(map[string]any)
		clients, ok := texts(m["clientIds"])
		if !ok || len(auds) == 0 {
			return bad("audiences or clientIds")
		}
		for service, v := range auds {
			a, ok := text(v)
			if !ok || !services[service] || i.ours[a] {
				return bad("audiences")
			}
			i.audiences[service], i.ours[a] = a, true
		}
		for _, c := range clients {
			if i.ours[c] {
				return bad("clientIds")
			}
			i.ours[c] = true
		}
		if !i.loadKeys(m["jwks"]) {
			return bad("jwks")
		}
		r.issuers[i.name] = i
	}
	return r, nil
}

func (i *issuer) loadKeys(v any) bool {
	jwks, _ := v.(map[string]any)
	keys, ok := jwks["keys"].([]any)
	if !ok || !members(jwks, "keys") {
		return false
	}
	for _, x := range keys {
		k, _ := x.(map[string]any)
		if !members(k, "kty", "kid", "use", "alg", "n", "e") {
			return false
		}
		kid, ok := text(k["kid"])
		n, okN := k["n"].(string)
		e, okE := k["e"].(string)
		if !ok || !okN || !okE || i.keys[kid] != nil || k["kty"] != "RSA" || k["alg"] != algorithmRSA || k["use"] != "sig" {
			return false
		}
		nb, okN := decode(n)
		eb, okE := decode(e)
		if !okN || !okE || len(nb) == 0 || len(eb) == 0 || len(eb) > 4 || nb[0] == 0 || eb[0] == 0 { // a number has one spelling
			return false
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
		if pub.N.BitLen() < 2048 || pub.N.Bit(0) == 0 || pub.E < 3 || pub.E%2 == 0 {
			return false
		}
		i.keys[kid] = pub
	}
	return len(i.keys) > 0
}

// Issuers says how many sign-in services the registry has.
func (r *Registry) Issuers() int { return len(r.issuers) }

// Audience says whether every issuer names an audience for the service.
func (r *Registry) Audience(service string) bool {
	for _, i := range r.issuers {
		if i.audiences[service] == "" {
			return false
		}
	}
	return true
}

func typeIs(v any, want string) bool {
	s, ok := v.(string)
	if !ok || strings.IndexFunc(s, func(c rune) bool { return c > 126 || c < 33 }) >= 0 {
		return false
	}
	s = strings.ToLower(s)
	return strings.TrimPrefix(s, "application/") == strings.ToLower(want)
}

// Check judges a token made out to service. The error is always a Refusal.
func (r *Registry) Check(token, service string, now time.Time) (Person, error) {
	no := func(f Refusal) (Person, error) { return Person{}, f }
	parts := strings.Split(token, ".")
	if len(token) > maxToken || len(parts) != 3 {
		return no(Malformed)
	}
	hb, ok1 := decode(parts[0])
	cb, ok2 := decode(parts[1])
	sig, ok3 := decode(parts[2])
	if !ok1 || !ok2 || !ok3 || len(hb) > maxHeader || len(cb) > maxClaims {
		return no(Malformed)
	}
	h, err1 := strict.Object(hb)
	c, err2 := strict.Object(cb)
	if err1 != nil || err2 != nil {
		return no(Malformed)
	}
	for _, n := range []string{"iss", "aud", "sub", "iat", "exp"} {
		if _, ok := c[n]; !ok {
			return no(Malformed)
		}
	}
	iss, _ := c["iss"].(string)
	i := r.issuers[iss]
	if i == nil {
		return no(Issuer)
	}
	if _, ok := c[i.claim]; !ok {
		return no(Malformed)
	}
	if _, crit := h["crit"]; crit || !typeIs(h["typ"], i.tokenType) {
		return no(Malformed)
	}
	// A token that is bound or limited in a way this service doesn't check.
	for _, n := range []string{"cnf", "authorization_details"} {
		if _, there := c[n]; there {
			return no(Malformed)
		}
	}
	if h["alg"] != algorithmRSA {
		return no(Algorithm)
	}
	kid, _ := h["kid"].(string)
	key := i.keys[kid]
	if key == nil {
		return no(Signer)
	}
	d := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, d[:], sig) != nil {
		return no(Signature)
	}
	if !i.audience(c["aud"], i.audiences[service]) {
		return no(Audience)
	}
	sub, ok := name(c["sub"])
	if !ok {
		return no(Malformed)
	}
	if jti, there := c["jti"]; there {
		if _, ok := name(jti); !ok {
			return no(Malformed)
		}
	}
	if v, ok := c[i.claim].(string); !ok || !bytes.Equal([]byte(v), []byte(i.value)) {
		return no(Tenant)
	}
	iat, ok1 := strict.Whole(c["iat"])
	exp, ok2 := strict.Whole(c["exp"])
	nbf, ok3 := int64(0), true
	if v, there := c["nbf"]; there {
		nbf, ok3 = strict.Whole(v)
	}
	if !ok1 || !ok2 || !ok3 || exp <= iat || exp-iat > i.life {
		return no(Lifetime)
	}
	if t := now.Unix() + i.skew; iat > t || nbf > t {
		return no(NotYet)
	}
	if exp <= now.Unix() {
		return no(Expired)
	}
	return Person{OrganizationID: i.organization, Issuer: i.name, Subject: sub, Expires: time.Unix(exp, 0)}, nil
}

// audience: our own name, no other name of ours; strangers may stand beside it.
func (i *issuer) audience(v any, own string) bool {
	if s, ok := v.(string); ok {
		v = []any{s}
	}
	l, _ := v.([]any)
	found := false
	for _, x := range l {
		s, ok := x.(string)
		if !ok {
			return false
		}
		if s == own {
			found = true
		} else if i.ours[s] {
			return false
		}
	}
	return found && own != ""
}
