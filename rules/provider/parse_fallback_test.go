package provider

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/resource"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func noBundle(string) resource.BundleFile { return nil }

type callbackTunnel struct{ P.Tunnel }

func (callbackTunnel) RuleUpdateCallback() *utils.Callback[P.RuleProvider] { return updateCallback }

var updateCallback = utils.NewCallback[P.RuleProvider]()

// The first address answers 200 with something that is not a rule list: the
// parsers alone would load an empty (yaml) or a nonsense (text) rule set.
func TestParseRuleProviderFallbackURLs(t *testing.T) {
	old := tunnel
	SetTunnel(callbackTunnel{})
	defer SetTunnel(old)

	for _, tc := range []struct{ name, format, bad, good string }{
		{"yaml without rules", "yaml", "message: not found\ncode: 404\n", "payload:\n  - example.com\n"},
		{"text as html", "text", "<!DOCTYPE html>\n<html>\nblocked\n</html>\n", "example.com\n"},
		{"empty text", "text", "\n", "example.com\n"},
		{"broken mrs", "mrs", "not an mrs file", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			C.SetHomeDir(t.TempDir())
			serve := func(body string) *httptest.Server {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
				t.Cleanup(s.Close)
				return s
			}
			main, backup := serve(tc.bad), serve(tc.good)
			p, err := ParseRuleProvider("rules", map[string]any{
				"type":          "http",
				"behavior":      "domain",
				"format":        tc.format,
				"url":           main.URL,
				"fallback-urls": []any{backup.URL},
			}, nil, noBundle)
			require.NoError(t, err)
			defer p.(*RuleSetProvider).Close()
			err = p.Initial()
			if tc.good == "" {
				require.ErrorContains(t, err, backup.URL)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, 1, p.Count())
			assert.True(t, p.Match(&C.Metadata{Host: "example.com"}, C.RuleMatchHelper{}))
		})
	}
}

func TestParseRuleProviderBadFallbackURL(t *testing.T) {
	C.SetHomeDir(t.TempDir())
	_, err := ParseRuleProvider("rules", map[string]any{
		"type":          "http",
		"behavior":      "domain",
		"url":           "https://example.com/r.yaml",
		"fallback-urls": []any{"file:///etc/passwd"},
	}, nil, noBundle)
	assert.ErrorContains(t, err, "fallback-urls: entry 1")
}
