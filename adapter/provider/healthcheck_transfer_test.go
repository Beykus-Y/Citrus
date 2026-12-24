package provider

import (
	"context"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type transferProxy struct {
	C.Proxy
	name    string
	tests   map[string]adapter.TransferTest
	timeout time.Duration
}

func (p *transferProxy) Name() string                      { return p.name }
func (p *transferProxy) AliveForTestUrl(string) bool       { return true }
func (p *transferProxy) LastDelayForTestUrl(string) uint16 { return 1 }
func (p *transferProxy) SetTransferTest(u string, t adapter.TransferTest) {
	if p.tests == nil {
		p.tests = map[string]adapter.TransferTest{}
	}
	p.tests[u] = t
}
func (p *transferProxy) URLTestTimeout(_ context.Context, timeout time.Duration, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	p.timeout = timeout
	return 1, nil
}

// The proxies of a later provider update get the transfer tests too.
func TestHealthCheckTransferFollowsProviderUpdate(t *testing.T) {
	first, second := &transferProxy{name: "a"}, &transferProxy{name: "b"}
	hc := NewHealthCheck([]C.Proxy{first}, "https://example.com/f", 1234, 0, true, nil)
	defer hc.close()
	test := adapter.TransferTest{MinBytes: 1000, Stall: time.Second}
	hc.SetTransferTest("https://example.com/f", test)
	hc.SetTransferTest("https://example.com/f", adapter.TransferTest{MinBytes: 10, Stall: time.Second})
	hc.setProxies([]C.Proxy{second})
	assert.Equal(t, map[string]adapter.TransferTest{"https://example.com/f": test}, second.tests)
	hc.check()
	assert.Equal(t, 1234*time.Millisecond, second.timeout)
}

func TestParseProxyProviderTransfer(t *testing.T) {
	parse := func(hc map[string]any) (*HealthCheck, error) {
		p, err := ParseProxyProvider("p", map[string]any{
			"type":         "inline",
			"payload":      []map[string]any{{"name": "a", "type": "direct"}},
			"health-check": hc,
		}, nil)
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = p.(*InlineProvider).Close() })
		return p.(*InlineProvider).healthCheck, nil
	}
	hc, err := parse(map[string]any{"enable": true, "url": "https://example.com/f"})
	require.NoError(t, err)
	assert.Empty(t, hc.transfers)

	hc, err = parse(map[string]any{"enable": true, "url": "https://example.com/f", "min-bytes": 65536, "stall": 1500})
	require.NoError(t, err)
	assert.Equal(t, map[string]adapter.TransferTest{"https://example.com/f": {MinBytes: 65536, Stall: 1500 * time.Millisecond}}, hc.transfers)

	_, err = parse(map[string]any{"enable": true, "url": "http://example.com/f", "min-bytes": 65536})
	assert.ErrorContains(t, err, "min-bytes")
}
