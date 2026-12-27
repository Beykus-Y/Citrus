package tunnel_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/component/loopback"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	RC "github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// namedFailure fails with its own name in the error; lazy fails in the first
// write instead of the dial, as an outbound with a deferred handshake does.
type namedFailure struct {
	*outbound.Base
	lazy bool
}

// fail stops the retries of the tunnel, so one connection is one dial.
func (o namedFailure) fail() error { return fmt.Errorf("%w by %s", loopback.ErrReject, o.Name()) }

func (o namedFailure) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	if o.lazy {
		c, _ := net.Pipe()
		return outbound.NewConn(lazyConn{c, o.fail()}, o), nil
	}
	return nil, o.fail()
}

func (o namedFailure) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, o.fail()
}

type lazyConn struct {
	net.Conn
	err error
}

func (c lazyConn) NeedHandshake() bool       { return true }
func (c lazyConn) Write([]byte) (int, error) { return 0, c.err }

func newLoadBalance(t *testing.T, name string, proxies ...C.Proxy) C.Proxy {
	t.Helper()
	pd, err := provider.NewCompatibleProvider(name, proxies, provider.NewHealthCheck(proxies, "", 0, 0, true, nil))
	require.NoError(t, err)
	t.Cleanup(func() { _ = pd.Close() })
	lb, err := outboundgroup.NewLoadBalance(outboundgroup.GroupCommonOption{Name: name},
		outboundgroup.LoadBalanceOption{Strategy: "round-robin"}, proxies[0], []P.ProxyProvider{pd})
	require.NoError(t, err)
	return adapter.NewProxy(lb)
}

// The history names the proxy that failed, not the one a round-robin group
// would pick next.
func TestFailedConnectionsNameTheProxyOfLoadBalance(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		for _, nested := range []bool{false, true} {
			t.Run(fmt.Sprintf("lazy=%v,nested=%v", lazy, nested), func(t *testing.T) {
				var proxies []C.Proxy
				for _, name := range []string{"a", "b", "c"} {
					proxies = append(proxies, adapter.NewProxy(namedFailure{outbound.NewBase(outbound.BaseOption{Name: name, Type: C.Socks5, UDP: true, ProviderName: "from-" + name}), lazy}))
				}
				group := newLoadBalance(t, "balance", proxies...)
				want := func(leaf string) C.Chain { return C.Chain{leaf, "balance"} }
				if nested {
					group = newLoadBalance(t, "outer", group)
					want = func(leaf string) C.Chain { return C.Chain{leaf, "balance", "outer"} }
				}
				tunnel.UpdateProxies(map[string]C.Proxy{group.Name(): group}, nil)
				tunnel.UpdateRules([]C.Rule{RC.NewMatch(group.Name())}, nil, nil)
				tunnel.SetMode(tunnel.Rule)
				tunnel.OnRunning()
				statistic.SetFailedHistory(20, time.Minute)
				t.Cleanup(func() {
					statistic.SetFailedHistory(0, 0)
					tunnel.OnSuspend()
					tunnel.UpdateRules(nil, nil, nil)
				})
				history := statistic.Failed()

				for i := 0; i < 4; i++ {
					client, server := net.Pipe()
					tunnel.Tunnel.HandleTCPConn(server, &C.Metadata{
						NetWork: C.TCP, Type: C.SOCKS5, Host: "tcp.example", DstPort: 443,
						SrcIP: netip.MustParseAddr("127.0.0.1"), SrcPort: 40000,
					})
					_ = client.Close()
				}
				for i := 0; i < 4; i++ {
					src := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(45000+i))
					tunnel.Tunnel.HandleUDPPacket(packetFrom{droppedPacket{[]byte("x")}, src}, &C.Metadata{
						NetWork: C.UDP, Type: C.SOCKS5, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 53,
						SrcIP: src.Addr(), SrcPort: src.Port(),
					})
				}
				require.Eventually(t, func() bool { return len(history.Snapshot(0).Connections) == 8 }, 10*time.Second, 10*time.Millisecond)

				seen := map[string]int{}
				for _, fc := range history.Snapshot(0).Connections {
					leaf := fc.Error[strings.LastIndex(fc.Error, " ")+1:]
					assert.Equal(t, want(leaf), fc.Chain, "%s: %s", fc.Metadata.NetWork, fc.Error)
					if assert.Len(t, fc.ProviderChain, len(fc.Chain)) {
						assert.Equal(t, "from-"+leaf, fc.ProviderChain[0])
					}
					seen[leaf]++
				}
				assert.Len(t, seen, 3, "the group went round")
			})
		}
	}
}
