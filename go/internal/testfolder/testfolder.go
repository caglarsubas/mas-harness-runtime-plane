// Package testfolder lays out the settings folder of the gateway as the chart mounts it. For tests alone.
package testfolder

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"planeon/runtime/internal/testcerts"
	"planeon/runtime/internal/testsignin"
)

type m = map[string]any

const secret = "a-secret-for-tests-only-of-40-characters"

// New writes settings.json, the files that it names, and server/. Its two ports are only named, not opened.
func New(t *testing.T, ca *testcerts.CA, change func(m)) string {
	t.Helper()
	return With(t, ca, SignIn(t), change)
}

// SignIn is the service whose registry the folder holds.
func SignIn(t *testing.T) *testsignin.Service {
	t.Helper()
	service, err := testsignin.New(testsignin.Options{Issuer: "https://127.0.0.1:1/tenant", OrganizationID: "tenant.a", TenantClaim: "org", TenantValue: "a",
		ClientID: "console", RedirectURIs: []string{"http://127.0.0.1:1/signin/return"},
		Audiences:    map[string]string{"experience-gateway": "aud-gw", "orchestration-api": "aud-orch", "policy-decision": "aud-policy"},
		FirstService: "experience-gateway", ExchangeClientID: "gw", ExchangeSecret: secret,
		Scopes: map[string]string{"policy": "policy-decision", "tasks": "orchestration-api"},
		People: []testsignin.Person{{Subject: "person-ada", Name: "Ada"}}, Lifetime: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

// With does it for a given sign-in service.
func With(t *testing.T, ca *testcerts.CA, service *testsignin.Service, change func(m)) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "server"), 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	certificate, key := ca.Files("127.0.0.1", "planeon-experience-gateway")
	for name, from := range map[string]string{"server/tls.crt": certificate, "server/tls.key": key} {
		b, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		put(name, b)
	}
	if err := os.Mkdir(filepath.Join(dir, "records"), 0o700); err != nil {
		t.Fatal(err)
	}
	put("server/ca.crt", ca.PEM)
	put("registry.json", service.RegistryJSON())
	put("secret", []byte(secret))
	put("short-secret", []byte(secret[:31])) // too short for a token between our own services
	s := m{"callPort": 8443, "healthPort": 8080, "tlsCertificateFile": "server/tls.crt", "tlsKeyFile": "server/tls.key",
		"trustedCaFile": "server/ca.crt", "recordFile": filepath.Join(dir, "records/questions"), "routeId": "answer.general", "registryFile": "registry.json", "policyAddress": "https://planeon-policy-decision:8443",
		"tasksAddress": "https://planeon-orchestration-api:8443", "knowledgeAddress": "https://planeon-knowledge-api:8443",
		"exchangeAddress": "http://127.0.0.1:8463/token", "exchangeClientId": "gw", "exchangeClientSecretFile": "secret", "exchangeScopePolicy": "policy",
		"exchangeScopeTasks": "tasks", "knowledgeReaderTokenFile": "secret", "tasksCallerKeyFile": "secret", "statePersonToTasks": true,
		"noticeId": "notice.test", "noticeDigest": "sha256:0", "pollMilliseconds": 500, "heartbeatSeconds": 15, "callLimitMilliseconds": 5000}
	change(s)
	b, _ := json.Marshal(s)
	put("settings.json", b)
	return dir
}
