package dns

import (
	"net"
	"testing"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/sockopt/sockopttest"

	"github.com/stretchr/testify/require"
)

// No process of another user can bind the UDP port of the DNS listener. While
// the listener carried SO_REUSEADDR, one bound to 127.0.0.1 beside the
// listener on [::] received every query sent to 127.0.0.1 and could answer it.
func TestListenUDPClosedToOtherUsers(t *testing.T) {
	p, err := listenUDP(inbound.NewListenConfig(), "[::]:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = p.Close() })
	sockopttest.RequireUDPPortClosedToOtherUsers(t, uint16(p.LocalAddr().(*net.UDPAddr).Port))
}
