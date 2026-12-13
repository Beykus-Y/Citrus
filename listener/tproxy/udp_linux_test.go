package tproxy

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/sockopt"
	"github.com/metacubex/mihomo/common/sockopt/sockopttest"

	"github.com/stretchr/testify/require"
)

// The TProxy UDP listener no longer sets SO_REUSEADDR: a socket of another user
// on a more specific address of its port would win the TPROXY socket lookup,
// and TPROXY drops what it would assign to that non-transparent socket.
func TestNewUDPClosedToOtherUsers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("IP_TRANSPARENT needs root")
	}
	l, err := NewUDP("[::]:0", nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	sockopttest.RequireUDPPortClosedToOtherUsers(t, uint16(l.packetConn.LocalAddr().(*net.UDPAddr).Port))
}

// The reply to a client that asked another host on the port of one of our UDP
// listeners (DNS on 0.0.0.0:53, a client asking 8.8.8.8:53) binds that host's
// address, and with two such clients each reply socket gets only the
// datagrams of its own client.
func TestDialUDPOnPortOfOwnListener(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("IP_TRANSPARENT needs root")
	}
	listener, err := net.ListenPacket("udp4", "0.0.0.0:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	require.NoError(t, sockopt.UDPReuseaddr(listener))
	// The host the clients asked: 127.0.0.2 is local, so no TProxy routes are needed.
	origDst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 2}), uint16(listener.LocalAddr().(*net.UDPAddr).Port))

	clients := make([]*net.UDPConn, 2)
	replies := make([]*net.UDPConn, len(clients))
	for i := range clients {
		clients[i], err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		t.Cleanup(func() { _ = clients[i].Close() })
		replies[i], err = dialUDP("udp", origDst, clients[i].LocalAddr().(*net.UDPAddr).AddrPort())
		require.NoError(t, err, "reply to client %d", i)
		t.Cleanup(func() { _ = replies[i].Close() })
	}

	for i, client := range clients {
		answer := fmt.Sprintf("answer %d", i)
		_, err = replies[i].Write([]byte(answer))
		require.NoError(t, err)
		require.Equal(t, answer, readFrom(t, client, origDst))

		query := fmt.Sprintf("query %d", i)
		_, err = client.WriteToUDPAddrPort([]byte(query), origDst)
		require.NoError(t, err)
		require.Equal(t, query, readFrom(t, replies[i], client.LocalAddr().(*net.UDPAddr).AddrPort()))
	}
}

func readFrom(t *testing.T, c *net.UDPConn, from netip.AddrPort) string {
	t.Helper()
	require.NoError(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 64)
	n, got, err := c.ReadFromUDPAddrPort(buf)
	require.NoError(t, err)
	require.Equal(t, from, got)
	return string(buf[:n])
}
