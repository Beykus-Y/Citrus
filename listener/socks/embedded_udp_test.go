package socks_test

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	authStore "github.com/metacubex/mihomo/listener/auth"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/socks"
	"github.com/metacubex/mihomo/sdk"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/tunnel"
)

// An actual recvfrom completes, then the producer is held before the socket
// listener sees the result. Close does not release this user-space barrier.
type gatedUDPRead struct {
	net.PacketConn
	sync.Once
	received, resume, released chan struct{}
}

func (c *gatedUDPRead) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	buf := make([]byte, 2048)
	n, addr, err := c.ReadFrom(buf)
	if err != nil {
		return nil, nil, nil, err
	}
	var put func()
	c.Do(func() {
		close(c.received)
		<-c.resume
		put = func() { close(c.released) }
	})
	return buf[:n], put, addr, nil
}

type gatedUDPListenConfig struct {
	C.InboundListenConfig
	conn   *gatedUDPRead
	opened atomic.Bool
}

func (c *gatedUDPListenConfig) ListenPacket(_ context.Context, network, addr string) (net.PacketConn, error) {
	if c.opened.CompareAndSwap(false, true) {
		return c.conn, nil
	}
	return net.ListenPacket(network, addr)
}

// Test a socket read that starts in one generation and hands the datagram
// over after the next generation begins. This covers the actual SOCKS/mixed
// UDP producer, not merely the tunnel's subsequent queuedUDP handoff.
func TestEmbeddedUDPReceiveGeneration(t *testing.T) {
	if err := sdk.Initialize(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer sdk.Stop()
	if err := sdk.Start("mode: direct\n", -1); err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	held := &gatedUDPRead{PacketConn: pc, received: make(chan struct{}), resume: make(chan struct{}), released: make(chan struct{})}
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(held.resume) }) }
	defer resume()
	listener, err := socks.NewUDPWithConfig(LC.AuthServer{Listen: pc.LocalAddr().String(), AuthStore: authStore.Nil}, &gatedUDPListenConfig{conn: held}, tunnel.Tunnel)
	if err != nil {
		pc.Close()
		t.Fatal(err)
	}
	defer listener.Close()
	target, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	client, err := net.Dial("udp", listener.Address())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	send := func(payload string) {
		t.Helper()
		message, err := socks5.EncodeUDPPacket(socks5.ParseAddr(target.LocalAddr().String()), []byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(message); err != nil {
			t.Fatal(err)
		}
	}
	send("old")
	select {
	case <-held.received:
	case <-time.After(5 * time.Second):
		t.Fatal("datagram never reached receive barrier")
	}
	// The listener must rebind the same endpoint, even while a completed old
	// receive has not handed its packet off yet.
	if err := sdk.ResetNetwork(); err != nil {
		t.Fatal(err)
	}
	send("fresh")
	resume()
	select {
	case <-held.released:
	case <-time.After(5 * time.Second):
		t.Fatal("old datagram was not released")
	}
	// A new datagram from exactly the same client is forwarded, and the
	// target sees only the fresh payload. An old datagram cannot precede it.
	var buf [64]byte
	_ = target.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := target.ReadFrom(buf[:])
	if err != nil || string(buf[:n]) != "fresh" {
		t.Fatalf("destination got %q: %v", buf[:n], err)
	}
}
