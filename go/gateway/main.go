// The gateway: a signed-in person opens a session, asks one question and reads
// its answer with its source. Settings: settings.json in PLANEON_SETTINGS_DIR.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"os"
	"time"

	"planeon/runtime/internal/gateway"
	"planeon/runtime/internal/identity"
	"planeon/runtime/internal/program"
	"planeon/runtime/internal/record"
)

type settings struct {
	ListenAddress            string `json:"listenAddress" optional:"yes"`
	CallPort                 int    `json:"callPort"`
	HealthPort               int    `json:"healthPort"`
	TLSCertificateFile       string `json:"tlsCertificateFile" optional:"yes"`
	TLSKeyFile               string `json:"tlsKeyFile" optional:"yes"`
	TrustedCAFile            string `json:"trustedCaFile" optional:"yes"` // the installation's one CA
	SignInCAFile             string `json:"signInCaFile" optional:"yes"`  // the CA of the customer's sign-in service
	RecordFile               string `json:"recordFile"`                   // a whole path
	RouteID                  string `json:"routeId"`
	RegistryFile             string `json:"registryFile"`
	PolicyAddress            string `json:"policyAddress"`
	TasksAddress             string `json:"tasksAddress"`
	ExchangeAddress          string `json:"exchangeAddress"`
	ExchangeClientID         string `json:"exchangeClientId"`
	ExchangeClientSecretFile string `json:"exchangeClientSecretFile"`
	ExchangeScopePolicy      string `json:"exchangeScopePolicy"`
	ExchangeScopeTasks       string `json:"exchangeScopeTasks"`
	KnowledgeAddress         string `json:"knowledgeAddress"`
	KnowledgeReaderTokenFile string `json:"knowledgeReaderTokenFile"`
	TasksCallerKeyFile       string `json:"tasksCallerKeyFile"`
	StatePersonToTasks       bool   `json:"statePersonToTasks"`
	NoticeID                 string `json:"noticeId"`
	NoticeDigest             string `json:"noticeDigest"`
	PollMilliseconds         int    `json:"pollMilliseconds"`
	HeartbeatSeconds         int    `json:"heartbeatSeconds"`
	CallLimitMilliseconds    int    `json:"callLimitMilliseconds"`
	AnswerLimitSeconds       int    `json:"answerLimitSeconds" optional:"yes"`
}

// defaults: the task service gives a task 300 seconds; the rest is reserve.
var defaults = settings{ListenAddress: "127.0.0.1", AnswerLimitSeconds: 330}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, done := program.Stopped()
	defer done()
	if code, err := run(ctx, os.Getenv("PLANEON_SETTINGS_DIR"), log); err != nil {
		log.Error("gateway ends", "reason", err.Error())
		os.Exit(code)
	}
}

// run serves until ctx ends. The number is the program's end code beside an error.
func run(ctx context.Context, folder string, log *slog.Logger) (int, error) {
	s := defaults
	if err := program.Settings(folder, &s); err != nil {
		return program.SettingsRefused, err
	}
	questions, err := record.Open(s.RecordFile, log)
	if err != nil {
		return program.SettingsRefused, err
	}
	defer questions.Close() // after the last call has ended
	g, err := build(folder, s, questions, log)
	if err != nil {
		return program.SettingsRefused, err
	}
	door, err := program.Listening{Address: s.ListenAddress, CallPort: s.CallPort, HealthPort: s.HealthPort,
		CertificateFile: program.File(folder, s.TLSCertificateFile), KeyFile: program.File(folder, s.TLSKeyFile)}.Open()
	if errors.Is(err, program.PortRefused) {
		return 1, err
	}
	if err != nil {
		return program.SettingsRefused, err
	}
	log.Info("gateway starts", "listen", s.ListenAddress, "callPort", s.CallPort, "callsWithTls", s.TLSKeyFile != "",
		"sessions", "in memory, a restart forgets them",
		"provisional", s.StatePersonToTasks, "provisionalMeans", "the person is stated to orchestration-api and not proven")
	ready := func() string {
		if questions.Writable() {
			return ""
		}
		return record.NotWritable
	}
	return 1, door.Serve(ctx, g, ready, g.Close, log)
}

func build(folder string, s settings, questions *record.Record, log *slog.Logger) (*gateway.Gateway, error) {
	var ours, theirs *x509.CertPool
	var err error
	if s.TrustedCAFile != "" {
		if ours, err = program.Trust(program.File(folder, s.TrustedCAFile), 1); err != nil {
			return nil, err
		}
	}
	if s.SignInCAFile != "" {
		if theirs, err = program.Trust(program.File(folder, s.SignInCAFile), 100); err != nil {
			return nil, err
		}
	}
	for _, a := range []string{s.PolicyAddress, s.TasksAddress, s.KnowledgeAddress} {
		if err := program.CallAddress(a, false, ours != nil); err != nil {
			return nil, err
		}
	}
	if err := program.CallAddress(s.ExchangeAddress, true, theirs != nil); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(program.File(folder, s.RegistryFile))
	if err != nil {
		return nil, errors.New("the registry's file can't be read")
	}
	registry, err := identity.LoadRegistry(b)
	if err != nil {
		return nil, err
	}
	secret, caller := program.Secret(program.File(folder, s.ExchangeClientSecretFile)), program.Token(program.File(folder, s.TasksCallerKeyFile))
	reader := program.Token(program.File(folder, s.KnowledgeReaderTokenFile))
	for _, read := range []func() (string, error){secret, caller, reader} {
		if _, err := read(); err != nil {
			return nil, err
		}
	}
	return gateway.New(gateway.Config{Registry: registry, RouteID: s.RouteID, PolicyURL: s.PolicyAddress, TasksURL: s.TasksAddress,
		TokenURL: s.ExchangeAddress, ExchangeClientID: s.ExchangeClientID, ExchangeSecret: secret, PolicyScope: s.ExchangeScopePolicy,
		TasksScope: s.ExchangeScopeTasks, TasksCallerKey: caller, PassagesURL: s.KnowledgeAddress, PassagesKey: reader, StatePerson: s.StatePersonToTasks,
		NoticeID: s.NoticeID, NoticeDigest: s.NoticeDigest, Trust: ours, SignInTrust: theirs,
		PollEvery: time.Duration(s.PollMilliseconds) * time.Millisecond, Heartbeat: time.Duration(s.HeartbeatSeconds) * time.Second,
		CallLimit: time.Duration(s.CallLimitMilliseconds) * time.Millisecond, AnswerLimit: time.Duration(s.AnswerLimitSeconds) * time.Second, Record: questions, Log: log})
}
