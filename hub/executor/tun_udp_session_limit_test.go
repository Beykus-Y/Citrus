package executor

import (
	"testing"

	"github.com/metacubex/mihomo/tunnel"

	"github.com/stretchr/testify/require"
)

// A reload applies the limit, and one without the key brings the default back.
func TestUpdateTunUDPSessionLimit(t *testing.T) {
	general := *GetGeneral()
	t.Cleanup(func() { _ = tunnel.SetTUNUDPSessionLimit(0) })
	general.Tun.Enable = false
	general.Tun.UDPSessionLimit = 123
	updateTun(&general)
	require.Equal(t, 123, tunnel.TUNUDPSessionLimit())
	require.Equal(t, 123, GetGeneral().Tun.UDPSessionLimit)
	general.Tun.UDPSessionLimit = 0
	updateTun(&general)
	require.Equal(t, tunnel.DefaultTUNUDPSessionLimit, tunnel.TUNUDPSessionLimit())
}
