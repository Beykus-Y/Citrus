package outboundgroup

import (
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type transferProvider struct {
	*provider.InlineProvider
	tests map[string]adapter.TransferTest
}

func (p *transferProvider) RegisterTransferTest(u string, t adapter.TransferTest) { p.tests[u] = t }

func parseTransferGroup(t *testing.T, option map[string]any) (map[string]adapter.TransferTest, error) {
	t.Helper()
	inline, err := provider.ParseProxyProvider("sub", map[string]any{
		"type": "inline", "payload": []map[string]any{{"name": "x", "type": "direct"}},
	}, nil)
	require.NoError(t, err)
	pd := &transferProvider{inline.(*provider.InlineProvider), map[string]adapter.TransferTest{}}
	config := map[string]any{"name": "g", "type": "url-test", "use": []string{"sub"}, "proxies": []string{"DIRECT"}}
	for k, v := range option {
		config[k] = v
	}
	proxies := map[string]C.Proxy{"DIRECT": adapter.NewProxy(outbound.NewDirect()), "COMPATIBLE": adapter.NewProxy(outbound.NewCompatible())}
	_, err = ParseProxyGroup(config, proxies, map[string]P.ProxyProvider{"sub": pd}, nil, nil)
	return pd.tests, err
}

func TestParseGroupTransfer(t *testing.T) {
	tests, err := parseTransferGroup(t, map[string]any{"url": "https://example.com/f"})
	require.NoError(t, err)
	assert.Empty(t, tests)

	tests, err = parseTransferGroup(t, map[string]any{"url": "https://example.com/f", "min-bytes": 65536, "timeout": 2000})
	require.NoError(t, err)
	assert.EqualValues(t, 65536, tests["https://example.com/f"].MinBytes)
	assert.EqualValues(t, 2000, tests["https://example.com/f"].Stall.Milliseconds())

	for _, bad := range []map[string]any{
		{"min-bytes": 65536}, // the default URL has no body
		{"url": "http://example.com/f", "min-bytes": 65536},
		{"url": "https://example.com/f", "min-bytes": 2 << 20},
		{"url": "https://example.com/f", "stall": 500},
	} {
		_, err = parseTransferGroup(t, bad)
		assert.Error(t, err, bad)
	}
}
