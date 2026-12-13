package sockopt_test

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/metacubex/mihomo/common/sockopt"
	"github.com/metacubex/mihomo/common/sockopt/sockopttest"

	"github.com/stretchr/testify/require"
)

// listenShared binds a dual-stack UDP listener on a free port and calls
// UDPReuseaddr on it, as the DNS and the UDP inbounds do after their bind.
func listenShared(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "[::]:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	require.NoError(t, sockopt.UDPReuseaddr(pc))
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func TestUDPReuseaddrClosedToOtherUsers(t *testing.T) {
	sockopttest.RequireUDPPortClosedToOtherUsers(t, listenShared(t))
}

// A socket of the listener's own user binds its port with SO_REUSEPORT: the
// TProxy replies rely on it when the original destination is that port.
func TestUDPReuseaddrOpenToSameUser(t *testing.T) {
	port := listenShared(t)
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		return sockopt.RawConnReuseport(rc)
	}}
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	pc, err := lc.ListenPacket(context.Background(), "udp4", addr.String())
	require.NoError(t, err)
	require.NoError(t, pc.Close())
}
