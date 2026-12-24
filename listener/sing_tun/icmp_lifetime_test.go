package sing_tun

import (
	"context"
	"errors"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/tunnel"
	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
	"testing"
)

// The unprivileged socket, unlike a raw socket, needs its constructor's
// context in WritePacket. Exercise that behavior deterministically.
type contextPing struct{ context.Context }

func (p contextPing) WritePacket(*buf.Buffer) error { return p.Err() }
func (p contextPing) IsClosed() bool                { return p.Err() != nil }
func (p contextPing) Close() error                  { return nil }
func TestEmbeddedICMPDestinationOutlivesPreparation(t *testing.T) {
	tunnel.BeginEmbeddedFlows()
	tunnel.OnRunning()
	defer func() { tunnel.OnSuspend(); tunnel.EndEmbeddedFlows(); tunnel.WaitEmbeddedFlows() }()
	ctx, closeListener := context.WithCancel(context.Background())
	defer closeListener()
	h := &ListenerHandler{lifetime: ctx, ListenerHandler: &sing.ListenerHandler{ListenerConfig: sing.ListenerConfig{Tunnel: tunnel.Tunnel, Type: C.TUN}}}
	d, err := h.prepareConnection(N.NetworkICMP, M.ParseSocksaddr("192.0.2.1"), M.ParseSocksaddr("192.0.2.2"), func(c context.Context) (tun.DirectRouteDestination, error) { return contextPing{c}, nil })
	if err != nil || d == nil {
		t.Fatalf("ICMP destination: %v %v", d, err)
	}
	if err = d.WritePacket(nil); err != nil {
		t.Fatalf("first echo: %v", err)
	}
	closeListener()
	if !errors.Is(d.WritePacket(nil), context.Canceled) {
		t.Fatal("ICMP destination survived listener shutdown")
	}
}
