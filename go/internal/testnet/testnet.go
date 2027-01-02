// Package testnet lets the servers and callers of a test meet in memory, so that
// a test needs no port: the official check gives none, not even on 127.0.0.1.
// For tests alone.
package testnet

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"time"
)

var (
	mu    sync.Mutex
	doors = map[string]*listener{}
	last  = 20000
)

// Use sends every caller without a transport of its own through memory. A test
// that calls anybody else is refused, so none of them reaches a real port.
func Use() { http.DefaultTransport.(*http.Transport).DialContext = Dial }

// Through does the same for a caller with its own transport, before its first call.
func Through(callers ...*http.Client) {
	for _, c := range callers {
		c.Transport.(*http.Transport).DialContext = Dial
	}
}

// NewServer is httptest.NewServer without a port.
func NewServer(h http.Handler) *httptest.Server {
	s := NewUnstartedServer(h)
	s.Start()
	return s
}

func NewUnstartedServer(h http.Handler) *httptest.Server {
	return &httptest.Server{Listener: Listen(), Config: &http.Server{Handler: h}}
}

type address string

func (address) Network() string  { return "tcp" }
func (a address) String() string { return string(a) }

type listener struct {
	at      address
	waiting chan net.Conn
	closed  chan struct{}
	once    sync.Once
}

// Listen opens a door at an address that nobody else has.
func Listen() net.Listener {
	mu.Lock()
	defer mu.Unlock()
	last++
	l := &listener{at: address("127.0.0.1:" + strconv.Itoa(last)), waiting: make(chan net.Conn), closed: make(chan struct{})}
	doors[string(l.at)] = l
	return l
}

func (l *listener) Addr() net.Addr { return l.at }
func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.waiting:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *listener) Close() error {
	l.once.Do(func() {
		close(l.closed)
		mu.Lock()
		defer mu.Unlock()
		delete(doors, string(l.at))
	})
	return nil
}

// Dial reaches the doors of this process alone.
func Dial(ctx context.Context, network, to string) (net.Conn, error) {
	refused := &net.OpError{Op: "dial", Net: network, Addr: address(to), Err: os.ErrNotExist}
	mu.Lock()
	l := doors[to]
	mu.Unlock()
	if l == nil {
		return nil, refused
	}
	up, down := newLane(), newLane()
	select {
	case l.waiting <- &conn{in: up, out: down, here: l.at, there: "127.0.0.1:1"}:
		return &conn{in: down, out: up, here: "127.0.0.1:1", there: l.at}, nil
	case <-l.closed:
		return nil, refused
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// room is what one direction holds before the writer has to wait, as a system's buffer does.
const room = 256 << 10

// lane is one direction of a connection.
type lane struct {
	mu               sync.Mutex
	held             []byte
	written, dropped bool // the writer has closed; the reader has closed
	readBy, writeBy  time.Time
	changed          chan struct{}
}

func newLane() *lane { return &lane{changed: make(chan struct{})} }

// change alters the lane and wakes whoever waits at it.
func (l *lane) change(what func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	what()
	l.wake()
}

func (l *lane) wake() {
	close(l.changed)
	l.changed = make(chan struct{})
}

// wait is called with the lock held and returns with it held.
func (l *lane) wait(until time.Time) {
	changed := l.changed
	l.mu.Unlock()
	defer l.mu.Lock()
	var end <-chan time.Time
	if !until.IsZero() {
		t := time.NewTimer(time.Until(until))
		defer t.Stop()
		end = t.C
	}
	select {
	case <-changed:
	case <-end:
	}
}

func over(t time.Time) bool { return !t.IsZero() && !time.Now().Before(t) }

func (l *lane) read(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		switch {
		case l.dropped:
			return 0, net.ErrClosed
		case over(l.readBy):
			return 0, os.ErrDeadlineExceeded
		case len(b) == 0:
			return 0, nil
		case len(l.held) > 0:
			n := copy(b, l.held)
			l.held = l.held[n:]
			l.wake()
			return n, nil
		case l.written:
			return 0, io.EOF
		}
		l.wait(l.readBy)
	}
}

func (l *lane) write(b []byte) (n int, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		switch {
		case l.written:
			return n, net.ErrClosed
		case l.dropped:
			return n, io.ErrClosedPipe
		case over(l.writeBy):
			return n, os.ErrDeadlineExceeded
		case len(b) == 0:
			return n, nil
		}
		if free := min(room-len(l.held), len(b)); free > 0 {
			l.held = append(l.held, b[:free]...)
			n, b = n+free, b[free:]
			l.wake()
			continue
		}
		l.wait(l.writeBy)
	}
}

type conn struct {
	in, out     *lane
	here, there address
}

func (c *conn) Read(b []byte) (int, error)  { return c.in.read(b) }
func (c *conn) Write(b []byte) (int, error) { return c.out.write(b) }
func (c *conn) Close() error {
	c.out.change(func() { c.out.written = true })
	c.in.change(func() { c.in.dropped = true; c.in.held = nil })
	return nil
}
func (c *conn) LocalAddr() net.Addr  { return c.here }
func (c *conn) RemoteAddr() net.Addr { return c.there }
func (c *conn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *conn) SetReadDeadline(t time.Time) error {
	c.in.change(func() { c.in.readBy = t })
	return nil
}
func (c *conn) SetWriteDeadline(t time.Time) error {
	c.out.change(func() { c.out.writeBy = t })
	return nil
}
