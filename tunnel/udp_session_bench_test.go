package tunnel_test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	RC "github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/tunnel"
)

// sinkOutbound has UDP sessions without a socket: they take every datagram and
// answer none.
type sinkOutbound struct {
	*outbound.Direct
	sent chan struct{}
}

// wait takes one sent datagram.
func (o *sinkOutbound) wait(b *testing.B) {
	select {
	case <-o.sent:
		return
	default:
	}
	select {
	case <-o.sent:
	case <-time.After(5 * time.Second):
		b.Fatal("a datagram was lost")
	}
}

func (o *sinkOutbound) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return outbound.NewPacketConn(&sinkPacketConn{sent: o.sent, done: make(chan struct{})}, o), nil
}

type sinkPacketConn struct {
	sent chan struct{}
	done chan struct{}
	once sync.Once
}

func (c *sinkPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.done
	return 0, nil, net.ErrClosed
}

func (c *sinkPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	c.sent <- struct{}{}
	return len(b), nil
}

func (c *sinkPacketConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

func (c *sinkPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *sinkPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *sinkPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *sinkPacketConn) SetWriteDeadline(time.Time) error { return nil }

func setupSinkTunnel(b *testing.B) *sinkOutbound {
	b.Helper()
	level := log.Level()
	log.SetLevel(log.SILENT)
	o := &sinkOutbound{Direct: outbound.NewDirect(), sent: make(chan struct{}, 64)}
	tunnel.UpdateProxies(map[string]C.Proxy{"DIRECT": adapter.NewProxy(o)}, nil)
	tunnel.UpdateRules([]C.Rule{RC.NewMatch("DIRECT")}, nil, nil)
	tunnel.OnRunning()
	b.Cleanup(func() {
		tunnel.OnSuspend()
		tunnel.UpdateRules(nil, nil, nil)
		for deadline := time.Now().Add(5 * time.Second); tunnel.TUNUDPSessionCount() > 0 && time.Now().Before(deadline); {
			closeUDPSessions()
			time.Sleep(time.Millisecond)
		}
		log.SetLevel(level)
	})
	return o
}

func sinkPacket(client uint32, typ C.Type) (*e2ePacket, *C.Metadata) {
	var ip [4]byte
	binary.BigEndian.PutUint32(ip[:], 10<<24|client)
	src := netip.AddrPortFrom(netip.AddrFrom4(ip), 5000)
	return &e2ePacket{data: []byte("x"), src: net.UDPAddrFromAddrPort(src)}, &C.Metadata{
		NetWork: C.UDP, Type: typ,
		SrcIP: src.Addr(), SrcPort: src.Port(),
		DstIP: netip.AddrFrom4([4]byte{127, 0, 0, 1}), DstPort: 9,
	}
}

// BenchmarkUDPDatagram sends datagrams of one established session, 32 at a
// time, from the inbound to the outbound; SOCKS5 sessions are not limited.
func BenchmarkUDPDatagram(b *testing.B) {
	for _, bench := range []struct {
		name string
		typ  C.Type
	}{{"TUN", C.TUN}, {"SOCKS5", C.SOCKS5}} {
		b.Run(bench.name, func(b *testing.B) {
			o := setupSinkTunnel(b)
			packet, metadata := sinkPacket(sinkClient.Add(1), bench.typ) // not the session of an earlier run
			tunnel.Tunnel.HandleUDPPacket(packet, metadata)
			o.wait(b)
			b.ReportAllocs()
			b.ResetTimer()
			inFlight := 0
			for range b.N {
				if inFlight == 32 {
					o.wait(b)
					inFlight--
				}
				tunnel.Tunnel.HandleUDPPacket(packet, metadata)
				inFlight++
			}
			for ; inFlight > 0; inFlight-- {
				o.wait(b)
			}
		})
	}
}

// sinkClient numbers the clients.
var sinkClient atomic.Uint32

// BenchmarkUDPNewSessionAtLimit opens a session per datagram while the default
// number of sessions is open, so that each one needs another to be closed.
func BenchmarkUDPNewSessionAtLimit(b *testing.B) {
	o := setupSinkTunnel(b)
	open := func() {
		packet, metadata := sinkPacket(sinkClient.Add(1), C.TUN)
		tunnel.Tunnel.HandleUDPPacket(packet, metadata)
	}
	for range tunnel.DefaultTUNUDPSessionLimit {
		open()
		o.wait(b)
	}
	b.ReportAllocs()
	b.ResetTimer()
	inFlight := 0
	for range b.N {
		if inFlight == 32 {
			o.wait(b)
			inFlight--
		}
		open()
		inFlight++
	}
	for ; inFlight > 0; inFlight-- {
		o.wait(b)
	}
}
