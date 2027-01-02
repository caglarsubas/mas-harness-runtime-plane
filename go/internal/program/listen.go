package program

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// PortRefused: a port is taken, or the system does not give it.
var PortRefused = errors.New("a port is taken or refused")

const (
	here     = "127.0.0.1"
	maxCalls = 2000 // connections on callPort at the same time
	maxAsks  = 64   // on healthPort
)

// Listening says where a program takes calls and where it is asked for its health.
type Listening struct {
	Address                  string // in numbers: a name would first have to be looked up
	CallPort, HealthPort     int
	CertificateFile, KeyFile string // both or neither; without them this machine alone
}

// Door is both ports, open.
type Door struct{ calls, health net.Listener }

func (l Listening) check() (*tls.Config, error) {
	a, err := netip.ParseAddr(l.Address)
	if err != nil || a.String() != l.Address || a.Zone() != "" {
		return nil, errors.New("listenAddress is not an address in numbers")
	}
	for _, p := range []int{l.CallPort, l.HealthPort} {
		if p < 1024 || p > 65535 || l.CallPort == l.HealthPort {
			return nil, errors.New("callPort and healthPort are two ports from 1024 to 65535")
		}
	}
	if (l.CertificateFile == "") != (l.KeyFile == "") {
		return nil, errors.New("tlsCertificateFile and tlsKeyFile stand together or not at all")
	}
	if l.KeyFile != "" {
		return ownCertificate(l.CertificateFile, l.KeyFile)
	}
	if l.Address != here {
		return nil, errors.New("another address than 127.0.0.1 needs tlsCertificateFile and tlsKeyFile")
	}
	return nil, nil
}

// ownCertificate reads both files once: a new certificate needs a new start.
func ownCertificate(certificate, key string) (*tls.Config, error) {
	bad := errors.New("the certificate or its key can't be used")
	k, err := Closed(key)
	if err != nil {
		return nil, err
	}
	c, err := os.ReadFile(certificate)
	if err != nil {
		return nil, bad
	}
	pair, err := tls.X509KeyPair(c, k) // refuses a key with a password
	if err != nil {
		return nil, bad
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{pair}}, nil
}

// Open takes both ports. Any error but PortRefused is a wrong setting.
func (l Listening) Open() (*Door, error) {
	var files syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &files) != nil {
		files.Cur = 1024
	}
	return l.open(func(address string) (net.Listener, error) { return net.Listen("tcp", address) }, callBound(files.Cur), healthBound(files.Cur))
}

// callBound and healthBound leave more than half of the program's files to the calls that go out.
func callBound(files uint64) int { return int(max(1, min(maxCalls, files/3))) }

func healthBound(files uint64) int { return int(max(1, min(maxAsks, files/8))) }

// open does it with a given way to listen, so that a test needs no port.
func (l Listening) open(listen func(address string) (net.Listener, error), calls, health int) (*Door, error) {
	secure, err := l.check()
	if err != nil {
		return nil, err
	}
	d := &Door{}
	if d.health, err = listen(net.JoinHostPort(l.Address, strconv.Itoa(l.HealthPort))); err != nil {
		return nil, PortRefused
	}
	if d.calls, err = listen(net.JoinHostPort(l.Address, strconv.Itoa(l.CallPort))); err != nil {
		d.health.Close()
		return nil, PortRefused
	}
	d.calls, d.health = within(d.calls, calls), within(d.health, health)
	if secure != nil { // each connection shakes hands on its own, so a slow one holds up nobody
		d.calls = tls.NewListener(d.calls, secure)
	}
	return d, nil
}

// bounded takes no more connections than free has places. Whoever comes then
// waits at the system until one ends.
type bounded struct {
	net.Listener
	free   chan struct{}
	closed chan struct{}
	once   sync.Once
}

func within(l net.Listener, bound int) *bounded {
	return &bounded{Listener: l, free: make(chan struct{}, bound), closed: make(chan struct{})}
}

func (b *bounded) Accept() (net.Conn, error) {
	select {
	case b.free <- struct{}{}:
	case <-b.closed:
		return nil, net.ErrClosed
	}
	c, err := b.Listener.Accept()
	if err != nil {
		<-b.free
		return nil, err
	}
	return &place{Conn: c, leave: sync.OnceFunc(func() { <-b.free })}, nil
}

func (b *bounded) Close() error {
	b.once.Do(func() { close(b.closed) })
	return b.Listener.Close()
}

// place is a connection that gives its place back once.
type place struct {
	net.Conn
	leave func()
}

func (p *place) Close() error {
	defer p.leave()
	return p.Conn.Close()
}

// Serve answers until ctx ends, then runs stop and lets calls end. Health is
// answered to the last, so that whoever asks sees why no call is taken.
// ready gives a closed word for what is missing, or none.
func (d *Door) Serve(ctx context.Context, h http.Handler, ready func() string, stop func(), log *slog.Logger) error {
	var stopping atomic.Bool
	calls, health, words := server(h), server(healthRoutes(&stopping, ready)), &errorLog{log: log, every: time.Minute}
	health.SetKeepAlivesEnabled(false) // who asked gives the place back at once
	calls.ErrorLog, health.ErrorLog = words.logger(), words.logger()
	defer words.tell()
	defer health.Close()
	failed := make(chan error, 2)
	go func() { failed <- health.Serve(d.health) }()
	go func() { failed <- calls.Serve(d.calls) }()
	select {
	case err := <-failed:
		calls.Close()
		return err
	case <-ctx.Done():
	}
	stopping.Store(true)
	stop()
	end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return calls.Shutdown(end)
}

// healthRoutes stay without TLS: the cluster asks and can't check a
// certificate. So they say one closed word, and nothing else is here.
func healthRoutes(stopping *atomic.Bool, ready func() string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		live := r.URL.Path == "/health/live"
		if !live && r.URL.Path != "/health/ready" || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		status, word := 200, `{"status":"ready"}`
		switch {
		case live:
			word = `{"status":"alive"}`
		case stopping.Load():
			status, word = 503, `{"status":"not_ready","reasonCode":"STOPPING"}`
		default:
			if missing := ready(); missing != "" {
				status, word = 503, `{"status":"not_ready","reasonCode":"`+missing+`"}`
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, word)
	})
}
