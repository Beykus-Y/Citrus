package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// failingOutbound refuses every connection and counts them.
type failingOutbound struct {
	*outbound.Base
	dials atomic.Int32
}

func newFailing(name string, kind C.AdapterType) *failingOutbound {
	return &failingOutbound{Base: outbound.NewBase(outbound.BaseOption{Name: name, Type: kind, UDP: true})}
}

func (o *failingOutbound) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	o.dials.Add(1)
	return nil, errors.New("connection refused")
}

func (o *failingOutbound) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	o.dials.Add(1)
	return nil, errors.New("connection refused")
}

// A group whose servers all fail fails: it never goes past them to DIRECT, or
// to the COMPATIBLE that stands in for an empty group, neither before a health
// check has seen it nor after, also through a nested group.
func TestDeadGroupNeverGoesDirect(t *testing.T) {
	const url = "http://127.0.0.1:1/"
	for _, tc := range []struct{ kind, strategy string }{
		{"select", ""}, {"fallback", ""}, {"url-test", ""},
		{"load-balance", "round-robin"}, {"load-balance", "consistent-hashing"}, {"load-balance", "sticky-sessions"},
	} {
		for _, nested := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s %s nested=%v", tc.kind, tc.strategy, nested), func(t *testing.T) {
				a, b := newFailing("a", C.Vless), newFailing("b", C.Trojan)
				direct, compatible := newFailing("DIRECT", C.Direct), newFailing("COMPATIBLE", C.Compatible)
				proxies := map[string]C.Proxy{}
				for _, o := range []*failingOutbound{a, b, direct, compatible} {
					proxies[o.Name()] = adapter.NewProxy(o)
				}
				providers := map[string]P.ProxyProvider{}
				group := func(name string, members ...string) C.Proxy {
					config := map[string]any{"name": name, "type": tc.kind, "url": url, "proxies": members, "max-failed-times": 1}
					if tc.strategy != "" {
						config["strategy"] = tc.strategy
					}
					g, err := ParseProxyGroup(config, proxies, providers, nil, nil)
					require.NoError(t, err)
					proxies[name] = adapter.NewProxy(g)
					return proxies[name]
				}
				g := group("g", "a", "b")
				if nested {
					g = group("outer", "g")
				}

				dial := func() {
					for i := 0; i < 20; i++ {
						m := &C.Metadata{NetWork: C.TCP, Host: fmt.Sprintf("site%d.example", i), DstPort: 443}
						_, err := g.DialContext(context.Background(), m)
						require.Error(t, err)
						m.NetWork = C.UDP
						_, err = g.ListenPacketContext(context.Background(), m)
						require.Error(t, err)

						leaf := g
						for next := leaf; next != nil; next = next.Unwrap(m, false) {
							leaf = next
						}
						require.Contains(t, []string{"a", "b"}, leaf.Name())
					}
				}
				dial()
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				for _, name := range []string{"a", "b", "g"} {
					_, _ = proxies[name].URLTest(ctx, url, nil)
				}
				require.False(t, proxies["a"].AliveForTestUrl(url))
				require.False(t, proxies["b"].AliveForTestUrl(url))
				dial()

				require.Positive(t, a.dials.Load()+b.dials.Load())
				require.Zero(t, direct.dials.Load(), "went to DIRECT")
				require.Zero(t, compatible.dials.Load(), "went to COMPATIBLE")
			})
		}
	}
}

// An empty group (a provider that did not load, a filter that matches nothing)
// uses empty-fallback, whatever the kind of the group. REJECT keeps it closed.
func TestEmptyGroupUsesEmptyFallback(t *testing.T) {
	for _, kind := range []string{"select", "fallback", "url-test", "load-balance"} {
		t.Run(kind, func(t *testing.T) {
			proxies := map[string]C.Proxy{
				"DIRECT":     adapter.NewProxy(newFailing("DIRECT", C.Direct)),
				"COMPATIBLE": adapter.NewProxy(newFailing("COMPATIBLE", C.Compatible)),
				"REJECT":     adapter.NewProxy(outbound.NewReject()),
			}
			g, err := ParseProxyGroup(map[string]any{
				"name": "g", "type": kind, "use": []string{"p"}, "empty-fallback": "REJECT",
			}, proxies, map[string]P.ProxyProvider{"p": emptyProvider{}}, nil, nil)
			require.NoError(t, err)
			require.Equal(t, "REJECT", g.Unwrap(&C.Metadata{Host: "example.com"}, false).Name())
		})
	}
}

type emptyProvider struct{ P.ProxyProvider }

func (emptyProvider) Name() string               { return "p" }
func (emptyProvider) Proxies() []C.Proxy         { return nil }
func (emptyProvider) Version() uint32            { return 1 }
func (emptyProvider) Touch()                     {}
func (emptyProvider) VehicleType() P.VehicleType { return P.Inline }
func (emptyProvider) HealthCheckURL() string     { return "" }
