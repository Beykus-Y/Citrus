package provider

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A proxy provider with fallback-urls takes the proxies, and the
// subscription-userinfo, from the first address with a usable subscription.
// The main address here answers 200 with a document that has no proxies.
// Ported from Prizrak-Core (legiz-ru, 41aae66) and extended.
func TestParseProxyProviderFallbackURLs(t *testing.T) {
	main := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("subscription-userinfo", "upload=1; download=1; total=1; expire=1")
		_, _ = w.Write([]byte("message: subscription expired\n"))
	}))
	defer main.Close()
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("subscription-userinfo", "upload=10; download=20; total=300; expire=0")
		_, _ = w.Write([]byte("proxies:\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1080}\n"))
	}))
	defer backup.Close()

	p, err := ParseProxyProvider("sub", map[string]any{
		"type":          "http",
		"url":           main.URL + "/sub?token=x",
		"fallback-urls": []any{backup.URL + "/sub?token=x"},
		"path":          "./proxies/sub.yaml",
	}, nil)
	require.NoError(t, err)
	defer p.(*ProxySetProvider).Close()
	require.NoError(t, p.Initial())
	require.Len(t, p.Proxies(), 1)
	assert.Equal(t, "a", p.Proxies()[0].Name())
	assert.Equal(t, &SubscriptionInfo{Upload: 10, Download: 20, Total: 300}, p.(*ProxySetProvider).subscriptionInfo)
}

func TestParseProxyProviderBadFallbackURL(t *testing.T) {
	_, err := ParseProxyProvider("sub", map[string]any{
		"type":          "http",
		"url":           "https://example.com/sub",
		"fallback-urls": []any{"https://mirror.example/sub", "socks5://mirror.example/sub"},
	}, nil)
	assert.ErrorContains(t, err, "fallback-urls: entry 2")
}
