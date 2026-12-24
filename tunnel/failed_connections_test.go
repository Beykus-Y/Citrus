package tunnel_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type brokenOutbound struct{ *outbound.Base }

func (brokenOutbound) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return nil, errors.New("handshake failed, password=hunter2")
}

func (brokenOutbound) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, errors.New("no udp today")
}

type droppedPacket struct{ data []byte }

func (p droppedPacket) Data() []byte                              { return p.data }
func (droppedPacket) WriteBack(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (droppedPacket) Drop()                                       {}
func (droppedPacket) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40001}
}

// A dial that fails after its retries is one entry of the history, for TCP and
// UDP; with the history off nothing is kept.
func TestFailedConnectionsAreRecorded(t *testing.T) {
	tunnel.UpdateProxies(map[string]C.Proxy{
		"broken": adapter.NewProxy(brokenOutbound{outbound.NewBase(outbound.BaseOption{Name: "broken", Type: C.Socks5, UDP: true})}),
	}, nil)
	tunnel.UpdateRules([]C.Rule{RC.NewMatch("broken")}, nil, nil)
	tunnel.SetMode(tunnel.Rule)
	tunnel.OnRunning()
	t.Cleanup(func() {
		statistic.SetFailedHistory(0, 0)
		tunnel.OnSuspend()
		tunnel.UpdateRules(nil, nil, nil)
	})
	dial := func(host string) {
		client, server := net.Pipe()
		defer client.Close()
		tunnel.Tunnel.HandleTCPConn(server, &C.Metadata{
			NetWork: C.TCP, Type: C.SOCKS5, Host: host, DstPort: 443, InUser: "alice",
			SrcIP: netip.MustParseAddr("127.0.0.1"), SrcPort: 40000,
		})
	}
	dial("before.example")
	statistic.SetFailedHistory(10, time.Minute)
	history := statistic.Failed()
	dial("tcp.example")

	s := history.Snapshot(0)
	require.Len(t, s.Connections, 1)
	fc := s.Connections[0]
	assert.Equal(t, "tcp.example", fc.Metadata.Host)
	assert.Equal(t, C.TCP, fc.Metadata.NetWork)
	assert.Equal(t, C.Chain{"broken"}, fc.Chain)
	assert.Equal(t, "Match", fc.Rule)
	assert.Equal(t, "handshake failed, password=***", fc.Error)
	assert.Empty(t, fc.Metadata.InUser)
	assert.False(t, fc.Metadata.SrcIP.IsValid())

	tunnel.Tunnel.HandleUDPPacket(droppedPacket{[]byte("x")}, &C.Metadata{
		NetWork: C.UDP, Type: C.SOCKS5, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 53,
		SrcIP: netip.MustParseAddr("127.0.0.1"), SrcPort: 40001,
	})
	require.Eventually(t, func() bool { return len(history.Snapshot(0).Connections) == 2 }, 10*time.Second, 10*time.Millisecond)
	fc = history.Snapshot(1).Connections[0]
	assert.Equal(t, C.UDP, fc.Metadata.NetWork)
	assert.Equal(t, "no udp today", fc.Error)
}
