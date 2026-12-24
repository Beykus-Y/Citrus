package tunnel_test

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupDirectTunnel(t *testing.T) {
	t.Helper()
	proxies := map[string]C.Proxy{
		"DIRECT": adapter.NewProxy(outbound.NewDirect()),
	}
	match, err := rules.ParseRule("MATCH", "", "DIRECT", nil, nil)
	require.NoError(t, err)
	tunnel.UpdateProxies(proxies, nil)
	tunnel.UpdateRules([]C.Rule{match}, nil, nil)
	tunnel.OnRunning()
	t.Cleanup(func() {
		tunnel.OnSuspend()
		tunnel.UpdateRules(nil, nil, nil)
		closeUDPSessions()
		waitTUNUDPSessions(t, 0)
	})
	closeUDPSessions()
	waitTUNUDPSessions(t, 0)
}

func waitTUNUDPSessions(t *testing.T, n int) {
	t.Helper()
	require.Eventually(t, func() bool { return tunnel.TUNUDPSessionCount() == n }, 5*time.Second, 10*time.Millisecond,
		"%d TUN UDP sessions counted, want %d", tunnel.TUNUDPSessionCount(), n)
}

// udpSessionSources returns the source ports of the open UDP sessions of an
// inbound type.
func udpSessionSources(typ C.Type) []uint16 {
	var ports []uint16
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		if md := c.Info().Metadata; md != nil && md.NetWork == C.UDP && md.Type == typ {
			ports = append(ports, md.SrcPort)
		}
		return true
	})
	slices.Sort(ports)
	return ports
}

// sendAndRead sends data through TUN from src to node and returns the address
// it arrived from: the session's outbound socket.
func sendAndRead(t *testing.T, src netip.AddrPort, node *e2eNode, data []byte) *net.UDPAddr {
	t.Helper()
	send(src, node, data)
	buf := make([]byte, 2048)
	require.NoError(t, node.conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	n, from, err := node.conn.ReadFromUDP(buf)
	require.NoError(t, err)
	require.Equal(t, string(data), string(buf[:n]))
	return from
}

// Each local socket that sends through TUN is a session with an outbound
// socket of its own. Past the limit the sessions whose last datagram, either
// way, is the oldest are closed, and the others keep their socket.
func TestTUNUDPSessionLimit(t *testing.T) {
	setupDirectTunnel(t)
	t.Cleanup(tunnel.OverrideTUNUDPSessionLimit(3))

	node := newE2ENode(t)
	src := func(port uint16) netip.AddrPort {
		return netip.AddrPortFrom(netip.MustParseAddr("192.168.1.30"), port)
	}
	sources := func(want ...uint16) func() bool {
		return func() bool { return slices.Equal(udpSessionSources(C.TUN), want) }
	}

	sendAndRead(t, src(41001), node, []byte("a"))
	bOutbound := sendAndRead(t, src(41002), node, []byte("b"))
	sendAndRead(t, src(41003), node, []byte("c"))
	assert.Equal(t, 3, tunnel.TUNUDPSessionCount(), "up to the limit nothing is closed")
	sendAndRead(t, src(41004), node, []byte("d"))
	assert.Equal(t, 3, tunnel.TUNUDPSessionCount())
	require.Eventually(t, sources(41002, 41003, 41004), 5*time.Second, 10*time.Millisecond,
		"the oldest session is closed: %v", udpSessionSources(C.TUN))

	// a datagram from the remote side counts as activity too: b outlives c
	_, err := node.conn.WriteToUDP([]byte("reply to b"), bOutbound)
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	sendAndRead(t, src(41005), node, []byte("e"))
	require.Eventually(t, sources(41002, 41004, 41005), 5*time.Second, 10*time.Millisecond,
		"the idle session is closed: %v", udpSessionSources(C.TUN))

	// the next datagram of a closed session opens it again, on a new socket
	sendAndRead(t, src(41003), node, []byte("c again"))
	require.Eventually(t, sources(41002, 41003, 41005), 5*time.Second, 10*time.Millisecond,
		"%v", udpSessionSources(C.TUN))
	assert.Equal(t, 3, tunnel.TUNUDPSessionCount())
}

// Only TUN is limited: the sessions of a proxy inbound are the clients' own,
// on a server they belong to many users.
func TestUDPSessionLimitLeavesOtherInbounds(t *testing.T) {
	setupDirectTunnel(t)
	t.Cleanup(tunnel.OverrideTUNUDPSessionLimit(1))

	node := newE2ENode(t)
	for port := uint16(42001); port <= 42003; port++ {
		sendAs(netip.AddrPortFrom(netip.MustParseAddr("192.168.1.31"), port), "socks-in", "", node, []byte("x"))
	}
	assert.Len(t, node.received(), 3)
	assert.Equal(t, []uint16{42001, 42002, 42003}, udpSessionSources(C.SOCKS5))
	assert.Zero(t, tunnel.TUNUDPSessionCount())
}
