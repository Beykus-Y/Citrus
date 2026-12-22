package route

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/Nemu-x/desync"
	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDesyncUDPProbeCountsAnswers(t *testing.T) {
	for _, firstOnly := range []bool{false, true} {
		t.Run(map[bool]string{false: "sustained", true: "initial-only"}[firstOnly], func(t *testing.T) {
			server, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer server.Close()
			client, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			go func() {
				buffer := make([]byte, 2048)
				seen := 0
				for {
					n, addr, e := server.ReadFrom(buffer)
					if e != nil {
						return
					}
					if n != 74 {
						continue
					}
					seen++
					reply := append([]byte{}, buffer[:n]...)
					binary.BigEndian.PutUint16(reply, 2)
					// An answer with another SSRC from the peer does not count.
					bad := append([]byte{}, reply...)
					bad[4] ^= 0xff
					_, _ = server.WriteTo(bad, addr)
					if !firstOnly || seen <= 3 {
						_, _ = server.WriteTo(reply, addr)
					}
				}
			}()
			result, err := runDesyncUDPProbe(ctx, client, server.LocalAddr().(*net.UDPAddr).AddrPort())
			require.NoError(t, err)
			if firstOnly {
				assert.Equal(t, desyncUDPProbeResult{Sent: 6, Received: 3, MaxConsecutiveLoss: 3, DurationMS: result.DurationMS}, result, "stops after three losses in a row")
			} else {
				assert.Equal(t, desyncUDPProbeResult{Sent: 12, Received: 12, DurationMS: result.DurationMS}, result)
			}
		})
	}
}

func TestDesyncUDPProbeCancellationClosesBlockedSocket(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_, err = runDesyncUDPProbe(ctx, pc, netip.MustParseAddrPort("127.0.0.1:9"))
	assert.Error(t, err)
	assert.Less(t, time.Since(start), time.Second)
}

// Only the peer of a connection that the group carries, or that the rules
// lead to it, may be probed: never a private, shared or low-port address.
func TestDesyncObservedPeer(t *testing.T) {
	proxies := desyncTestProxies()
	server := &routeTestProxy{name: "server", kind: C.Vless, udp: true}
	proxies[server.name] = server
	candidate := desyncTestOutbound(t, proxies, map[string]any{"name": "desync-voice~split", "tlsrec": "1+s"})
	group := desyncTestGroup(t, proxies, "select", "desync-voice", candidate.Name(), "PASS")
	setDesyncTunnel(t, proxies,
		[3]string{"PROCESS-NAME", "Discord.exe", "desync-voice"},
		[3]string{"MATCH", "", server.name},
	)
	target := netip.MustParseAddrPort("104.29.2.2:19330")
	groups := []C.Proxy{group}
	voice := func(process string) *C.Metadata {
		return &C.Metadata{NetWork: C.UDP, Type: C.TUN, Process: process, DstIP: target.Addr(), DstPort: target.Port()}
	}
	owned := func() bool {
		m, name := desyncObservedPeer(context.Background(), target, groups)
		return m != nil && name == group.Name()
	}

	assert.False(t, owned(), "no connection")
	tracker := observeUDP(t, "browser", voice("browser.exe"), server.name)
	assert.False(t, owned(), "a connection the rules send elsewhere")
	tracker.info.Chain = []string{candidate.Name(), group.Name()}
	assert.True(t, owned(), "a connection through the group")

	inner := observeUDP(t, "inner", voice("Discord.exe"), server.name)
	inner.info.Metadata.Type = C.INNER
	tracker.info.Chain = []string{server.name}
	assert.False(t, owned(), "a probe of the core is no application")
	inner.info.Metadata.Type = C.TUN
	assert.True(t, owned(), "the group is on PASS, the rules lead the connection to it")

	tcp := voice("Discord.exe")
	tcp.NetWork = C.TCP
	inner.info.Metadata = tcp
	assert.False(t, owned(), "TCP")

	for _, peer := range []string{"127.0.0.1:19330", "192.168.1.1:19330", "100.64.1.1:19330", "104.29.2.2:443", "[::1]:19330", "[fe80::1]:19330"} {
		target := netip.MustParseAddrPort(peer)
		observeUDP(t, peer, &C.Metadata{NetWork: C.UDP, Type: C.TUN, Process: "Discord.exe", DstIP: target.Addr(), DstPort: target.Port()}, candidate.Name(), group.Name())
		m, _ := desyncObservedPeer(context.Background(), target, groups)
		assert.Nil(t, m, peer)
	}
}

func callUDPProbe(t *testing.T, ctx context.Context, proxy C.Proxy, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("POST", "/desync/udp-probe", strings.NewReader(body))
	req = req.WithContext(context.WithValue(ctx, CtxKeyProxy, proxy))
	w := httptest.NewRecorder()
	probeDesyncUDP(w, req)
	return w.Code, w.Body.String()
}

func TestDesyncUDPProbeChecksTheCandidate(t *testing.T) {
	if !desync.SupportsUDPFake() {
		t.Skip("no UDP fake on this platform")
	}
	proxies := desyncTestProxies()
	udp := map[string]any{"ttl": 4, "repeats": 1, "packets": 3}
	candidate := desyncTestOutbound(t, proxies, map[string]any{"name": "desync-voice~f4", "udp": udp})
	current := desyncTestOutbound(t, proxies, map[string]any{"name": "desync-voice~f5", "udp": map[string]any{"ttl": 5}})
	tcpOnly := desyncTestOutbound(t, proxies, map[string]any{"name": "desync-voice~split", "tlsrec": "1+s"})
	loose := desyncTestOutbound(t, proxies, map[string]any{"name": "loose", "udp": udp})
	group := desyncTestGroup(t, proxies, "select", "desync-voice", current.Name(), candidate.Name(), tcpOnly.Name(), "PASS")
	setDesyncTunnel(t, proxies, [3]string{"MATCH", "", "DIRECT"})
	target := netip.MustParseAddrPort("1.1.1.1:19299")
	observeUDP(t, "voice", &C.Metadata{NetWork: C.UDP, Type: C.TUN, Process: `C:\Apps\Discord\Discord.exe`, DstIP: target.Addr(), DstPort: target.Port()}, current.Name(), group.Name())
	body := `{"target":"1.1.1.1:19299"}`

	for _, tc := range []struct {
		proxy C.Proxy
		body  string
		why   string
	}{
		{tcpOnly, body, "a desync outbound without udp"},
		{proxies["DIRECT"], body, "not a desync outbound"},
		{group, body, "a group"},
		{loose, body, "a desync outbound no group holds"},
		{candidate, `{"target":"1.1.1.1:19300"}`, "a peer nothing talks to"},
		{candidate, `{"target":"1.1.1.1:19299","count":100}`, "a field of its own"},
		{candidate, `{"target":"1.1.1.1"}`, "no port"},
	} {
		code, raw := callUDPProbe(t, context.Background(), tc.proxy, tc.body)
		assert.Equal(t, http.StatusBadRequest, code, "%s: %s", tc.why, raw)
	}

	desyncUDPProbeBusy.Store(true)
	code, raw := callUDPProbe(t, context.Background(), candidate, body)
	desyncUDPProbeBusy.Store(false)
	assert.Equal(t, http.StatusTooManyRequests, code, raw)

	// The request is valid; the canceled context keeps the probe from
	// sending anything to the public address.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code, raw = callUDPProbe(t, ctx, candidate, body)
	assert.Equal(t, http.StatusServiceUnavailable, code, raw)
	assert.False(t, desyncUDPProbeBusy.Load(), "the probe left the slot taken")
}
