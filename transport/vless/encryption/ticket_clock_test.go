package encryption

import (
	"net"
	"testing"
	"time"
)

// The server drops a ticket by the time of day. A client that compared the
// monotonic clock, which stops while a device sleeps, took a ticket for valid
// long after that, and its first connections after the sleep failed.
func TestTicketExpiresByWallClock(t *testing.T) {
	priv, public, _, err := GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer("mlkem768x25519plus.native.600s." + priv)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := NewClient("mlkem768x25519plus.native.0rtt." + public)
	if err != nil {
		t.Fatal(err)
	}
	// TCP, not net.Pipe: both ends write at once, and a pipe has no buffer.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		b, err := ln.Accept()
		if err != nil {
			return
		}
		defer b.Close()
		_, _ = server.Handshake(b, nil)
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = client.Handshake(a); err != nil {
		t.Fatal(err)
	}
	a.Close()
	<-done
	if !time.Now().Before(client.Expire) {
		t.Fatal("no ticket was stored")
	}
	if client.Expire != client.Expire.Round(0) {
		t.Fatal("the ticket's end has a monotonic clock reading")
	}
}
