// A sign-in service FOR TESTS ONLY: no password, invented people, this machine
// alone. Settings: settings.json in PLANEON_SETTINGS_DIR.
//
//	test-signin -make FOLDER   makes key.pem, jwks.json and registry.json once
//	test-signin                serves
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"planeon/runtime/internal/program"
	"planeon/runtime/internal/testsignin"
)

type person struct {
	Subject string `json:"subject"`
	Name    string `json:"name"`
}

type settings struct {
	Listen                   string            `json:"listen"`
	Issuer                   string            `json:"issuer"`
	OrganizationID           string            `json:"organizationId"`
	TenantClaim              string            `json:"tenantClaim"`
	TenantValue              string            `json:"tenantValue"`
	ClientID                 string            `json:"clientId"`
	RedirectURIs             []string          `json:"redirectUris"`
	Audiences                map[string]string `json:"audiences"`
	FirstService             string            `json:"firstService"`
	ExchangeClientID         string            `json:"exchangeClientId"`
	ExchangeClientSecretFile string            `json:"exchangeClientSecretFile"`
	Scopes                   map[string]string `json:"scopes"`
	People                   []person          `json:"people"`
	LifetimeSeconds          int               `json:"lifetimeSeconds"`
	KeyFile                  string            `json:"keyFile"`
}

func main() {
	folder := flag.String("make", "", "make the key and the two public files in this folder, and end")
	flag.Parse()
	if err := run(*folder); err != nil {
		fmt.Fprintln(os.Stderr, "test-signin ends:", err)
		os.Exit(program.SettingsRefused)
	}
}

func run(folder string) error {
	var s settings
	if err := program.Settings(os.Getenv("PLANEON_SETTINGS_DIR"), &s); err != nil {
		return err
	}
	o := testsignin.Options{Issuer: s.Issuer, OrganizationID: s.OrganizationID, TenantClaim: s.TenantClaim, TenantValue: s.TenantValue,
		ClientID: s.ClientID, RedirectURIs: s.RedirectURIs, Audiences: s.Audiences, FirstService: s.FirstService,
		ExchangeClientID: s.ExchangeClientID, Scopes: s.Scopes, Lifetime: time.Duration(s.LifetimeSeconds) * time.Second}
	for _, p := range s.People {
		o.People = append(o.People, testsignin.Person{Subject: p.Subject, Name: p.Name})
	}
	if folder != "" {
		return makeFiles(folder, o)
	}
	b, err := program.Closed(s.KeyFile)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return errors.New("the key's file has a wrong form")
	}
	if o.Key, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
		return errors.New("the key's file has a wrong form")
	}
	if o.ExchangeSecret, err = program.Secret(s.ExchangeClientSecretFile)(); err != nil {
		return err
	}
	service, err := testsignin.New(o)
	if err != nil {
		return err
	}
	fmt.Println("test-signin starts, FOR TESTS ONLY, no password is asked, on", s.Listen)
	return program.ServePlain(s.Listen, service)
}

// makeFiles never replaces a file that is there.
func makeFiles(folder string, o testsignin.Options) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	o.Key, o.ExchangeSecret = key, "not used here"
	s, err := testsignin.New(o)
	if err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		mode os.FileMode
		data []byte
	}{
		{"key.pem", 0o600, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})},
		{"jwks.json", 0o644, append(s.KeysJSON(), '\n')},
		{"registry.json", 0o644, append(s.RegistryJSON(), '\n')},
	} {
		w, err := os.OpenFile(filepath.Join(folder, f.name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.mode)
		if err != nil {
			return err
		}
		if _, err = w.Write(f.data); err == nil {
			err = w.Close()
		}
		if err != nil {
			return err
		}
	}
	return nil
}
