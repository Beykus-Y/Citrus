package outbound

// Tests of udp.stable-binding for sessions that are more than one voice
// association on one peer: several destinations, another SSRC, and sessions
// beyond the limits of the pool. Such a session has to work as it does
// without the option, with a socket nobody else uses.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// bindingPeer is a server that echoes datagrams and tells where they came from.
type bindingPeer struct {
	*net.UDPConn
	addr netip.AddrPort
	mu   sync.Mutex
	from map[string]netip.AddrPort // payload -> source
}

func newBindingPeer(t *testing.T) *bindingPeer {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	p := &bindingPeer{UDPConn: c, addr: desyncAddrPort(c.LocalAddr()), from: map[string]netip.AddrPort{}}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			p.mu.Lock()
			p.from[string(buf[:n])] = from
			p.mu.Unlock()
			if _, ok := desyncDiscovery(buf[:n], 1); ok {
				buf[1] = 2
			}
			_, _ = c.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return p
}

func (p *bindingPeer) source(data []byte) netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.from[string(data)]
}

// exchange sends data to the peer, checks the echo and returns the port the
// peer saw.
func (p *bindingPeer) exchange(t *testing.T, c net.PacketConn, data []byte) netip.AddrPort {
	t.Helper()
	bindingRoundtrip(t, c, p.addr, data)
	return p.source(data)
}

func bindingPeersOwner(target netip.AddrPort) (desyncBindingOwner, func(context.Context) (net.PacketConn, error)) {
	return desyncBindingOwner{source: netip.MustParseAddr("192.168.20.2"), target: target, process: "voice.exe", inbound: "tun", route: "a"},
		func(ctx context.Context) (net.PacketConn, error) {
			return (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
		}
}

// A voice session that also talks to other peers does so from a socket of its
// own, and its association stays on the shared one.
func TestDesyncBindingOtherPeersUseOwnSocket(t *testing.T) {
	voice, second, third := newBindingPeer(t), newBindingPeer(t), newBindingPeer(t)
	owner, factory := bindingPeersOwner(voice.addr)
	p := newDesyncBindingPool()
	defer p.Close()
	a, b := bindingSession(t, p, owner, factory), bindingSession(t, p, owner, factory)
	shared := voice.exchange(t, a, bindingDiscovery(7))
	voice.exchange(t, a, []byte("media a"))

	own := second.exchange(t, a, []byte("a to second"))
	if own == shared {
		t.Fatal("another peer got the shared socket")
	}
	if got := third.exchange(t, a, []byte("a to third")); got != own {
		t.Fatalf("one local socket shows two ports to other peers: %s and %s", own, got)
	}
	if got := voice.exchange(t, a, []byte("media a again")); got != shared {
		t.Fatal("the association lost its socket")
	}

	// The next session of the association shares the voice socket only.
	if got := voice.exchange(t, b, bindingDiscovery(7)); got != shared {
		t.Fatal("no handover")
	}
	voice.exchange(t, b, []byte("media b"))
	if got := second.exchange(t, b, []byte("b to second")); got == own || got == shared {
		t.Fatal("two sessions share the socket for other peers")
	}
	second.exchange(t, a, []byte("a to second again"))
	_ = a.Close()
	voice.exchange(t, b, []byte("media b after a closed"))
	second.exchange(t, b, []byte("b to second after a closed"))
}

// A session that is no voice association is an ordinary UDP socket: every
// peer sees one port, and a peer it never wrote to can answer (STUN, P2P).
func TestDesyncBindingPlainSessionIsOneSocket(t *testing.T) {
	stun, peer := newBindingPeer(t), newBindingPeer(t)
	owner, factory := bindingPeersOwner(stun.addr)
	p := newDesyncBindingPool()
	defer p.Close()
	c := bindingSession(t, p, owner, factory)
	mapped := stun.exchange(t, c, []byte("binding request"))
	if _, err := peer.WriteToUDPAddrPort([]byte("punch"), mapped); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 100)
	n, from, err := c.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "punch" || desyncAddrPort(from) != peer.addr {
		t.Fatalf("datagram of a new peer: %q from %v, %v", buf[:n], from, err)
	}
	if got := peer.exchange(t, c, []byte("answer")); got != mapped {
		t.Fatalf("the peer sees %s, the STUN server saw %s", got, mapped)
	}
	// Discovery later on does not move the session to another port.
	if got := stun.exchange(t, c, bindingDiscovery(5)); got != mapped {
		t.Fatal("the session changed its port")
	}
	_ = c.Close()
	if s := p.snapshot(); s.ActiveSockets != 0 {
		t.Fatalf("a socket nobody can share outlived its session: %+v", s)
	}
}

// The limits of the pool end the sharing, not the traffic.
func TestDesyncBindingLimitsFallBack(t *testing.T) {
	peer := newBindingPeer(t)
	owner, factory := bindingPeersOwner(peer.addr)
	t.Run("plain sessions", func(t *testing.T) {
		p := newDesyncBindingPool()
		defer p.Close()
		for i := 0; i < desyncBindingMaxGroups+8; i++ {
			peer.exchange(t, bindingSession(t, p, owner, factory), []byte(fmt.Sprint("plain ", i)))
		}
	})
	t.Run("members", func(t *testing.T) {
		p := newDesyncBindingPool()
		defer p.Close()
		var shared netip.AddrPort
		for i := 0; i < desyncBindingMaxMembers; i++ {
			shared = peer.exchange(t, bindingSession(t, p, owner, factory), bindingDiscovery(1))
		}
		if got := peer.exchange(t, bindingSession(t, p, owner, factory), bindingDiscovery(1)); got == shared {
			t.Fatal("the member limit does not hold")
		}
	})
	t.Run("associations", func(t *testing.T) {
		p := newDesyncBindingPool()
		defer p.Close()
		for i := 0; i < desyncBindingMaxGroups+2; i++ {
			peer.exchange(t, bindingSession(t, p, owner, factory), bindingDiscovery(uint32(i)))
		}
	})
}

// Past the session limit the outbound opens an ordinary socket.
func TestDesyncBindingSessionLimitListens(t *testing.T) {
	requireUDPFake(t)
	d := newTestDesync(t, DesyncOption{UDP: &DesyncUDPOption{TTL: 4, StableBinding: true}})
	defer d.Close()
	for i := 0; i <= desyncBindingMaxSessions; i++ {
		m := bindingMetadata()
		m.Type = C.TUN
		pc, err := d.ListenPacketContext(context.Background(), m)
		if err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
		defer pc.Close()
	}
}

// An application that starts another association (a new SSRC) from the same
// local socket keeps its port; the sessions of the old one keep theirs.
func TestDesyncBindingNewSSRCOnOneSocket(t *testing.T) {
	voice := newBindingPeer(t)
	owner, factory := bindingPeersOwner(voice.addr)
	p := newDesyncBindingPool()
	defer p.Close()
	a := bindingSession(t, p, owner, factory)
	first := voice.exchange(t, a, bindingDiscovery(1))
	voice.exchange(t, a, []byte("media 1"))
	if got := voice.exchange(t, a, bindingDiscovery(2)); got != first {
		t.Fatal("the only session of the socket changed its port")
	}
	voice.exchange(t, a, []byte("media 2"))

	b := bindingSession(t, p, owner, factory)
	if got := voice.exchange(t, b, bindingDiscovery(2)); got != first {
		t.Fatal("no handover of the new association")
	}
	voice.exchange(t, b, []byte("media 2 b"))
	moved := voice.exchange(t, b, bindingDiscovery(3))
	if moved == first {
		t.Fatal("two associations on one socket")
	}
	if got := voice.exchange(t, b, []byte("media 3 b")); got != moved {
		t.Fatal("media did not follow the association")
	}
	if got := voice.exchange(t, a, []byte("media 2 a")); got != first {
		t.Fatal("the remaining session lost its socket")
	}
}

// A quiet voice peer does not take the session's other peers down.
func TestDesyncBindingQuietPeerKeepsOthers(t *testing.T) {
	voice, other := newBindingPeer(t), newBindingPeer(t)
	owner, factory := bindingPeersOwner(voice.addr)
	p := newDesyncBindingPool()
	defer p.Close()
	c := bindingSession(t, p, owner, factory)
	voice.exchange(t, c, bindingDiscovery(1))
	own := other.exchange(t, c, []byte("one"))
	p.sweep(time.Now().Add(3 * desyncBindingIdle))
	if got := other.exchange(t, c, []byte("two")); got != own {
		t.Fatal("the socket for other peers changed")
	}
	voice.exchange(t, c, []byte("media after the pause"))
}

func TestDesyncBindingConcurrentPeers(t *testing.T) {
	voice := newBindingPeer(t)
	peers := []*bindingPeer{voice, newBindingPeer(t), newBindingPeer(t)}
	owner, factory := bindingPeersOwner(voice.addr)
	p := newDesyncBindingPool()
	defer p.Close()
	const sessions, packets = 4, 40
	var wg sync.WaitGroup
	for i := 0; i < sessions; i++ {
		c := bindingSession(t, p, owner, factory)
		voice.exchange(t, c, bindingDiscovery(uint32(i))) // an association each
		for k, peer := range peers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for n := 0; n < packets; n++ {
					if _, err := c.WriteTo([]byte(fmt.Sprintf("%d %d %d", i, k, n)), net.UDPAddrFromAddrPort(peer.addr)); err != nil {
						t.Error(err)
						return
					}
					time.Sleep(time.Millisecond)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, 100)
			for n := 0; n < packets*len(peers); n++ {
				l, from, err := c.ReadFrom(buf)
				if err != nil {
					t.Errorf("session %d after %d datagrams: %v", i, n, err)
					return
				}
				var session, k, seq int
				_, _ = fmt.Sscanf(string(buf[:l]), "%d %d %d", &session, &k, &seq)
				if session != i || desyncAddrPort(from) != peers[k].addr {
					t.Errorf("session %d got %q from %v", i, buf[:l], from)
				}
			}
		}()
	}
	wg.Wait()
}

// Deadlines, Close of a session and Close of the outbound (a config reload)
// reach the session's own socket, open or still being opened.
func TestDesyncBindingOwnSocketLifetime(t *testing.T) {
	peer := newBindingPeer(t)
	owner, factory := bindingPeersOwner(netip.MustParseAddrPort("127.0.0.1:9"))
	p := newDesyncBindingPool()
	defer p.Close()
	c := bindingSession(t, p, owner, factory)
	own := peer.exchange(t, c, []byte("open"))
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, _, err := c.ReadFrom(make([]byte, 10)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	_ = c.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := c.WriteTo([]byte("late"), net.UDPAddrFromAddrPort(peer.addr)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Time{})
	if got := peer.exchange(t, c, []byte("after the deadlines")); got != own {
		t.Fatal("a deadline replaced the socket")
	}
	read := make(chan error, 1)
	go func() { _, _, err := c.ReadFrom(make([]byte, 10)); read <- err }()
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("the reader outlived the outbound")
	}
	if free, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(own)); err != nil {
		t.Fatal("the socket is still open: ", err)
	} else {
		_ = free.Close()
	}
	if s := p.snapshot(); s.ActiveSockets != 0 || s.ActiveSessions != 0 {
		t.Fatalf("%+v", s)
	}

	p = newDesyncBindingPool()
	entered := make(chan struct{})
	c = bindingSession(t, p, owner, func(ctx context.Context) (net.PacketConn, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	written := make(chan error, 1)
	go func() {
		_, err := c.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(peer.addr))
		written <- err
	}()
	<-entered
	done := make(chan struct{})
	go func() { _ = p.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close waits for a socket being opened")
	}
	if <-written == nil {
		t.Fatal("a write after Close succeeded")
	}
}
