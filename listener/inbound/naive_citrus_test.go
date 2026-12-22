//go:build !no_naive

package inbound_test

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/authevent"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Citrus: the Naive inbound shows the site to whoever is not its user.

func listenNaive(t *testing.T, opt inbound.NaiveOption) (netip.AddrPort, *TestTunnel) {
	t.Helper()
	opt.BaseOption = inbound.BaseOption{NameStr: "naive_citrus", Listen: "127.0.0.1", Port: "0"}
	opt.Users = []inbound.AuthUser{{Username: "test", Password: userUUID}}
	in, err := inbound.NewNaive(&opt)
	require.NoError(t, err)
	return startAuthEventInbound(t, in)
}

// connect sends an HTTP/1 CONNECT with proxyAuth ("" none) to addr and
// returns the response and its body.
func connect(t *testing.T, addr, proxyAuth string) (*http.Response, string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.SetDeadline(time.Now().Add(5*time.Second)))
	req := "CONNECT 1.2.3.4:80 HTTP/1.1\r\nHost: 1.2.3.4:80\r\n"
	if proxyAuth != "" {
		req += "Proxy-Authorization: " + proxyAuth + "\r\n"
	}
	_, err = io.WriteString(c, req+"\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	require.NoError(t, err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func TestInboundNaive_FallbackPage(t *testing.T) {
	file := fallbackFile(t)
	addrPort, _ := listenNaive(t, inbound.NaiveOption{AllowInsecure: true, FallbackPage: file})
	addr := addrPort.String()

	resp, body := get(t, addr, "", "/")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, fallbackHTML, body)
	missing, missingBody := get(t, addr, "", "/missing")
	assert.Equal(t, http.StatusNotFound, missing.StatusCode)

	// A CONNECT without valid credentials gets what a missing page gets.
	for name, auth := range map[string]string{
		"no credentials": "",
		"wrong password": "Basic " + base64.StdEncoding.EncodeToString([]byte("test:wrong")),
	} {
		t.Run(name, func(t *testing.T) {
			resp, body := connect(t, addr, auth)
			assert.Equal(t, missing.StatusCode, resp.StatusCode)
			assert.Empty(t, resp.Header.Get("Proxy-Authenticate"))
			assert.Equal(t, missingBody, body)
		})
	}
}

func TestInboundNaive_PlainHTTPNeedsAllowInsecure(t *testing.T) {
	in, err := inbound.NewNaive(&inbound.NaiveOption{
		BaseOption: inbound.BaseOption{NameStr: "naive_plain", Listen: "127.0.0.1", Port: "0"},
		Users:      []inbound.AuthUser{{Username: "test", Password: userUUID}},
	})
	require.NoError(t, err)
	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	err = in.Listen(tunnel)
	if err == nil {
		_ = in.Close()
	}
	require.ErrorContains(t, err, "allow-insecure")
}

func TestInboundAuthEvent_Naive(t *testing.T) {
	events := subscribeAuthEvents(t)
	addrPort, tunnel := listenNaive(t, inbound.NaiveOption{AllowInsecure: true})

	out, err := outbound.NewNaive(outbound.NaiveOption{
		BasicOption: outbound.BasicOption{DialerForAPI: tunnel.NewDialer(), TunnelForAPI: tunnel},
		Name:        "naive_authevent",
		Server:      addrPort.Addr().String(),
		Port:        int(addrPort.Port()),
		UserName:    "test",
		Password:    "wrong",
		Protocol:    "http",
	})
	require.NoError(t, err)
	defer out.Close()

	dialRejected(out)
	e := waitAuthEvent(t, events, "naive", addrPort.String())
	assert.Equal(t, authevent.ReasonWrongCredentials, e.Reason)
	assert.Equal(t, http.MethodConnect, e.Method)
	assert.NotEmpty(t, e.Remote)

	connect(t, addrPort.String(), "")
	e = waitAuthEvent(t, events, "naive", addrPort.String())
	assert.Equal(t, authevent.ReasonNoCredentials, e.Reason)
}
