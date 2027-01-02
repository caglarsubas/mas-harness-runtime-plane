package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"planeon/runtime/internal/program"
	"planeon/runtime/internal/record"
	"planeon/runtime/internal/testcerts"
	"planeon/runtime/internal/testfolder"
	"planeon/runtime/internal/testnet"
)

type m = map[string]any

// None of these gets as far as a port. The program that does start is in porttests.
func TestTheProgramDoesNotStart(t *testing.T) {
	ca := testcerts.New(t)
	open := ca.Mode(nil, 0o640)
	for name, change := range map[string]func(m){
		"everybody without a certificate": func(s m) {
			s["listenAddress"] = "0.0.0.0"
			delete(s, "tlsCertificateFile")
			delete(s, "tlsKeyFile")
		},
		"https without the CA":             func(s m) { delete(s, "trustedCaFile") },
		"the sign-in's https, no CA of it": func(s m) { s["exchangeAddress"] = "https://signin.example.com:443/token" },
		"plain http to another program":    func(s m) { s["tasksAddress"] = "http://planeon-orchestration-api:8080" },
		"no health port":                   func(s m) { delete(s, "healthPort") },
		"the old member":                   func(s m) { s["listen"] = "127.0.0.1:8462" },
		"a short key for the tasks":        func(s m) { s["tasksCallerKeyFile"] = "short-secret" },
		"a short key for the sources":      func(s m) { s["knowledgeReaderTokenFile"] = "short-secret" },
		"no record":                        func(s m) { delete(s, "recordFile") },
		"a record at no whole path":        func(s m) { s["recordFile"] = "records/questions" },
		"a record in no folder":            func(s m) { s["recordFile"] = "/no/such/folder/questions" },
		"a record that others read":        func(s m) { s["recordFile"] = open },
		"no time for an answer":            func(s m) { s["answerLimitSeconds"] = 0 },
		"more than an hour for an answer":  func(s m) { s["answerLimitSeconds"] = 3601 },
		"a CA's file that holds a key":     func(s m) { s["trustedCaFile"] = "server/tls.key" },
	} {
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second) // if it starts all the same
		if code, err := run(ctx, testfolder.New(t, ca, change), slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil || code != program.SettingsRefused {
			t.Errorf("%s: %d %v", name, code, err)
		}
		stop()
	}
}

// build hands each CA to its own caller: the installation's to the one for our
// services, the customer's to the one for the sign-in service.
func TestEachCallerBelievesItsOwnCA(t *testing.T) {
	ours, theirs := testcerts.New(t), testcerts.New(t)
	folder := testfolder.New(t, ours, func(s m) {
		s["signInCaFile"], s["exchangeAddress"] = "server/customer.crt", "https://signin.example.com:443/token"
		s["exchangeClientSecretFile"] = "short-secret" // the customer's service says how long its secret is
	})
	if err := os.WriteFile(filepath.Join(folder, "server/customer.crt"), theirs.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	s := defaults
	if b, err := os.ReadFile(filepath.Join(folder, "settings.json")); err != nil || json.Unmarshal(b, &s) != nil {
		t.Fatal(err)
	}
	if s.AnswerLimitSeconds != 330 {
		t.Errorf("%d seconds for an answer, if nobody sets it", s.AnswerLimitSeconds)
	}
	questions, err := record.Open(s.RecordFile, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer questions.Close()
	g, err := build(folder, s, questions, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	services, signIn := g.Callers()
	testnet.Through(services, signIn)
	serve := func(ca *testcerts.CA) string {
		s := testnet.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		s.TLS, s.Config.ErrorLog = &tls.Config{Certificates: []tls.Certificate{ca.Pair("127.0.0.1")}}, log.New(io.Discard, "", 0)
		s.StartTLS()
		t.Cleanup(s.Close)
		return s.URL
	}
	a, b := serve(ours), serve(theirs)
	for _, c := range []struct {
		name    string
		by      *http.Client
		address string
		good    bool
	}{
		{"our service", services, a, true}, {"the customer's CA for our service", services, b, false},
		{"the sign-in service", signIn, b, true}, {"our CA for the sign-in service", signIn, a, false},
	} {
		res, err := c.by.Get(c.address)
		if err == nil {
			res.Body.Close()
		}
		if (err == nil) != c.good {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
