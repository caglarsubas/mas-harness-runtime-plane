package testnet

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

func pair(t *testing.T) (caller, server net.Conn) {
	t.Helper()
	l := Listen()
	defer l.Close()
	got := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); got <- c }()
	caller, err := Dial(context.Background(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return caller, <-got
}

// The other tests lean on these four: a limit ends a call that waits, a full
// buffer holds the writer, what was written before a close arrives, and nobody
// outside this process is reached.
func TestAConnectionInMemory(t *testing.T) {
	a, b := pair(t)
	late := make(chan error, 1)
	go func() { _, err := b.Read(make([]byte, 1)); late <- err }()
	time.Sleep(10 * time.Millisecond)
	_ = b.SetReadDeadline(time.Unix(1, 0)) // while it waits, as net/http does it
	var limit net.Error
	if err := <-late; !errors.As(err, &limit) || !limit.Timeout() {
		t.Errorf("a read behind its limit: %v", err)
	}
	_ = b.SetReadDeadline(time.Time{})

	_ = a.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	n, err := a.Write(make([]byte, room+1))
	if n != room || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a full buffer: %d %v", n, err)
	}
	a.Close()
	if all, err := io.ReadAll(b); err != nil || !bytes.Equal(all, make([]byte, room)) {
		t.Errorf("after the close: %d bytes, %v", len(all), err)
	}
	if _, err := b.Write([]byte("x")); err == nil {
		t.Error("a write to somebody who has left")
	}
	if _, err := a.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a read after its own close: %v", err)
	}
}

func TestNobodyElseIsReached(t *testing.T) {
	Use()
	if _, err := http.Get("http://127.0.0.1:1/"); err == nil {
		t.Error("somebody answered")
	}
	l := Listen()
	l.Close()
	if _, err := Dial(context.Background(), "tcp", l.Addr().String()); err == nil {
		t.Error("a closed door let somebody in")
	}
}
