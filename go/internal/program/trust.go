package program

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var nameForm = regexp.MustCompile(`\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\z`)

// CallAddress checks an address to call: https://NAME:PORT if its CA is known,
// plain http for 127.0.0.1 alone. Only some addresses have a path.
func CallAddress(address string, path, trusted bool) error {
	bad := errors.New("an address to call is not of the form https://name:port, or http://127.0.0.1:port on this machine")
	u, err := url.Parse(address)
	if err != nil || u.User != nil || u.Opaque != "" || strings.ContainsAny(address, "?#%\\") || strings.HasSuffix(address, "/") || !path && u.Path != "" {
		return bad
	}
	name := u.Hostname()
	if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 || len(name) > 253 || !nameForm.MatchString(name) {
		return bad
	}
	switch {
	case u.Scheme == "http" && name == here:
		return nil
	case u.Scheme == "https" && trusted:
		return nil
	case u.Scheme == "https":
		return errors.New("an https address needs the file of its CA")
	}
	return bad
}

// Trust reads a file of CA certificates, at most so many, and nothing else in
// it: no words before, between or behind them.
func Trust(file string, most int) (*x509.CertPool, error) {
	bad := errors.New("a CA's file can't be read or holds something else")
	rest, err := os.ReadFile(file)
	if err != nil {
		return nil, bad
	}
	pool, n := x509.NewCertPool(), 0
	for rest = bytes.TrimSpace(rest); len(rest) > 0; n++ {
		// Decode goes past whatever it can't read, so what it took has to be one block from its first letter on.
		block, behind := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 || n == most ||
			!bytes.HasPrefix(rest, []byte("-----BEGIN ")) || bytes.Count(rest[:len(rest)-len(behind)], []byte("-----BEGIN ")) != 1 {
			return nil, bad
		}
		rest = bytes.TrimSpace(behind)
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !c.BasicConstraintsValid || !c.IsCA {
			return nil, bad
		}
		pool.AddCert(c)
	}
	if n == 0 {
		return nil, bad
	}
	return pool, nil
}
