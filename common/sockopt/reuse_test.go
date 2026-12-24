package sockopt_test

import (
	"context"
	"net"
	"runtime"
	"syscall"
	"testing"

	"github.com/metacubex/mihomo/common/sockopt"

	"github.com/stretchr/testify/require"
)

// Outside Linux the UDP listeners share their port with nobody: a second
// socket cannot bind their address, whatever options it sets. Linux has its
// own tests, with a socket of another user.
func TestUDPReuseaddrPortNotShared(t *testing.T) {
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		t.Skip("sockets of the same user share the port on Linux")
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()
	require.NoError(t, sockopt.UDPReuseaddr(pc))

	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		return sockopt.RawConnReuseaddr(rc)
	}}
	second, err := lc.ListenPacket(context.Background(), "udp4", pc.LocalAddr().String())
	if err == nil {
		_ = second.Close()
	}
	require.Error(t, err, "a second socket took the port of the listener")
}

// A restarted listener gets its port back at once, also with datagrams of its
// clients unread and none of the options that share a port.
func TestUDPReuseaddrRebindsAtOnce(t *testing.T) {
	addr := "[::]:0"
	for i := 0; i < 50; i++ {
		pc, err := net.ListenPacket("udp", addr)
		require.NoError(t, err, "bind %d", i)
		require.NoError(t, sockopt.UDPReuseaddr(pc))
		addr = pc.LocalAddr().String()
		_, port, err := net.SplitHostPort(addr)
		require.NoError(t, err)
		client, err := net.Dial("udp4", net.JoinHostPort("127.0.0.1", port))
		require.NoError(t, err)
		_, err = client.Write([]byte("unread"))
		require.NoError(t, err)
		require.NoError(t, pc.Close())
		require.NoError(t, client.Close())
	}
}
