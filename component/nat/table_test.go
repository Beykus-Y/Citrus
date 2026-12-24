package nat

import (
	"net"
	"testing"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

type namedSender struct {
	C.PacketSender
	name string
}

func TestDeleteSender(t *testing.T) {
	table := New()
	older, newer := &namedSender{name: "older"}, &namedSender{name: "newer"}
	table.GetOrCreate("k", func() C.PacketSender { return newer })
	conn := &net.UDPConn{}
	require.True(t, table.AddForLocalConn("k", "r", conn))

	var closed []*net.UDPConn
	collect := func(_ string, conn *net.UDPConn) { closed = append(closed, conn) }
	require.False(t, table.DeleteSender("k", older, collect), "the key belongs to a newer session")
	require.Empty(t, closed)
	require.Same(t, conn, table.GetForLocalConn("k", "r"))

	require.True(t, table.DeleteSender("k", newer, collect))
	require.Equal(t, []*net.UDPConn{conn}, closed)
	require.False(t, table.DeleteSender("k", newer, collect))
	_, loaded := table.GetOrCreate("k", func() C.PacketSender { return newer })
	require.False(t, loaded)
}
