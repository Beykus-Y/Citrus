package tunnel

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// failOnce is a socket whose first read fails and which stays open, as on
// Windows after an ICMP "port unreachable" for an earlier reply.
type failOnce struct {
	net.PacketConn
	failed atomic.Bool
}

func (c *failOnce) ReadFrom(p []byte) (int, net.Addr, error) {
	if !c.failed.Swap(true) {
		return 0, nil, errors.New("connection reset")
	}
	return c.PacketConn.ReadFrom(p)
}

type failOnceConfig struct{ C.InboundListenConfig }

func (c failOnceConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	pc, err := c.InboundListenConfig.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &failOnce{PacketConn: pc}, nil
}

// After a failed read the loop looks whether the listener was closed. That
// must not race with Close (seen under -race only).
func TestUDPCloseAfterReadError(t *testing.T) {
	l, err := NewUDP("127.0.0.1:0", "127.0.0.1:53", "", failOnceConfig{inbound.NewListenConfig()}, nil)
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond) // the loop has looked
	require.NoError(t, l.Close())
}
