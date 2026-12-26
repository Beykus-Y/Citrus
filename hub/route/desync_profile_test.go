package route

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	R "github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// routeTestProxy is a proxy server of a subscription: connections go to
// address, datagrams through packet.
type routeTestProxy struct {
	C.Proxy
	name    string
	kind    C.AdapterType
	udp     bool
	leaf    C.Proxy
	address string
	packet  func() (net.PacketConn, error)
	dialed  func(*C.Metadata)
}

func (p *routeTestProxy) Name() string                                  { return p.name }
func (p *routeTestProxy) Type() C.AdapterType                           { return p.kind }
func (p *routeTestProxy) Addr() string                                  { return p.address }
func (p *routeTestProxy) ProxyInfo() C.ProxyInfo                        { return C.ProxyInfo{} }
func (p *routeTestProxy) SupportUDP() bool                              { return p.udp }
func (p *routeTestProxy) Unwrap(*C.Metadata, bool) C.Proxy              { return p.leaf }
func (p *routeTestProxy) Adapter() C.ProxyAdapter                       { return p }
func (p *routeTestProxy) ResolveUDP(context.Context, *C.Metadata) error { return nil }
func (p *routeTestProxy) DialOptions() []dialer.Option                  { return nil }

func (p *routeTestProxy) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	if p.dialed != nil {
		p.dialed(m)
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.address)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(c, p), nil
}

func (p *routeTestProxy) ListenPacketContext(_ context.Context, m *C.Metadata) (C.PacketConn, error) {
	if p.dialed != nil {
		p.dialed(m)
	}
	pc, err := p.packet()
	if err != nil {
		return nil, err
	}
	return outbound.NewPacketConn(pc, p), nil
}

// desyncTestProxies holds the built-in proxies a group needs.
func desyncTestProxies() map[string]C.Proxy {
	return map[string]C.Proxy{
		"DIRECT":     adapter.NewProxy(outbound.NewDirect()),
		"REJECT":     adapter.NewProxy(outbound.NewReject()),
		"PASS":       adapter.NewProxy(outbound.NewPass()),
		"COMPATIBLE": adapter.NewProxy(outbound.NewCompatible()),
	}
}

// desyncTestOutbound parses a desync outbound into proxies.
func desyncTestOutbound(t *testing.T, proxies map[string]C.Proxy, mapping map[string]any) C.Proxy {
	t.Helper()
	mapping["type"] = "desync"
	p, err := adapter.ParseProxy(mapping)
	require.NoError(t, err)
	t.Cleanup(func() { _ = p.Close() })
	proxies[p.Name()] = p
	return p
}

// desyncTestGroup adds a group of the given type over members to proxies.
func desyncTestGroup(t *testing.T, proxies map[string]C.Proxy, kind, name string, members ...string) C.Proxy {
	t.Helper()
	list := make([]any, 0, len(members))
	for _, m := range members {
		list = append(list, m)
	}
	g, err := outboundgroup.ParseProxyGroup(map[string]any{"name": name, "type": kind, "proxies": list}, proxies, map[string]P.ProxyProvider{}, nil, nil)
	require.NoError(t, err)
	p := adapter.NewProxy(g)
	proxies[name] = p
	return p
}

// setDesyncTunnel runs the tunnel with proxies and rules (type, payload,
// target) in rule mode until the test ends.
func setDesyncTunnel(t *testing.T, proxies map[string]C.Proxy, rules ...[3]string) {
	t.Helper()
	old, oldRules, oldMode := tunnel.SnapshotRules(), tunnel.Rules(), tunnel.Mode()
	t.Cleanup(func() {
		tunnel.UpdateProxies(old.Proxies, old.Providers)
		tunnel.UpdateRules(oldRules, old.SubRules, old.RuleProviders)
		tunnel.SetMode(oldMode)
	})
	parsed := make([]C.Rule, 0, len(rules))
	for _, r := range rules {
		rule, err := R.ParseRule(r[0], r[1], r[2], nil, nil)
		require.NoError(t, err)
		parsed = append(parsed, rule)
	}
	tunnel.UpdateProxies(proxies, nil)
	tunnel.UpdateRules(parsed, nil, nil)
	tunnel.SetMode(tunnel.Rule)
}

// observedTracker is an active connection for the probes to find.
type observedTracker struct {
	statistic.Tracker
	id   string
	info *statistic.TrackerInfo
}

func (t *observedTracker) ID() string                   { return t.id }
func (t *observedTracker) Info() *statistic.TrackerInfo { return t.info }

// observeUDP tracks a connection with metadata m through chain until the test
// ends.
func observeUDP(t *testing.T, id string, m *C.Metadata, chain ...string) *observedTracker {
	t.Helper()
	tracker := &observedTracker{id: "desync-probe-test/" + t.Name() + "/" + id, info: &statistic.TrackerInfo{Metadata: m, Chain: chain}}
	statistic.DefaultManager.Join(tracker)
	t.Cleanup(func() { statistic.DefaultManager.Leave(tracker) })
	return tracker
}

// profileAnswer is the answer of the profile probe as a client reads it.
type profileAnswer struct {
	OK                 bool   `json:"ok"`
	Route              string `json:"route"`
	Code               string `json:"code"`
	DurationMS         int64  `json:"durationMS"`
	Sent               *int   `json:"sent"`
	Received           int    `json:"received"`
	MaxConsecutiveLoss int    `json:"maxConsecutiveLoss"`
}

func callProfileProbe(t *testing.T, group C.Proxy, body string) (int, profileAnswer, string) {
	t.Helper()
	req := httptest.NewRequest("POST", "/", strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, group))
	w := httptest.NewRecorder()
	probeDesyncProfile(w, req)
	var out profileAnswer
	if w.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	}
	return w.Code, out, w.Body.String()
}

// localTLSServer serves the given names with a certificate the CA store
// trusts until the test ends; status is what it answers.
func localTLSServer(t *testing.T, status *int, names ...string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "desync-profile-test"}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	require.NoError(t, err)
	require.NoError(t, ca.AddCertificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))))
	t.Cleanup(ca.ResetCertificate)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(*status)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().String()
}

// The probe tests the route the rules after the group give, through that
// route, and selects nothing.
func TestDesyncProfileProbeHTTPS(t *testing.T) {
	status := http.StatusNoContent
	remote := &routeTestProxy{name: "private-subscription-name", kind: C.Vless, udp: true, address: localTLSServer(t, &status, "www.youtube.com")}
	proxies := desyncTestProxies()
	proxies[remote.name] = remote
	candidate := desyncTestOutbound(t, proxies, map[string]any{"name": "desync-youtube~split", "tlsrec": "1+s"})
	group := desyncTestGroup(t, proxies, "select", "desync-youtube", candidate.Name(), "PASS")
	setDesyncTunnel(t, proxies,
		[3]string{"DOMAIN-SUFFIX", "youtube.com", "desync-youtube"},
		[3]string{"PROCESS-NAME", "blocked.exe", "REJECT"},
		[3]string{"MATCH", "", remote.name},
	)
	body := `{"urls":["https://www.youtube.com/generate_204"]}`

	code, out, raw := callProfileProbe(t, group, body)
	require.Equal(t, http.StatusOK, code, raw)
	assert.True(t, out.OK, raw)
	assert.Equal(t, "remote", out.Route)
	assert.NotContains(t, raw, remote.name, "the name of the route leaked")
	assert.Nil(t, out.Sent, "UDP counts in an HTTPS answer")
	assert.Equal(t, candidate.Name(), group.Adapter().(outboundgroup.ProxyGroup).Now(), "the probe selected something")

	status = http.StatusServiceUnavailable
	_, out, raw = callProfileProbe(t, group, body)
	assert.False(t, out.OK, raw)
	assert.Equal(t, "reserve_https", out.Code)

	// process is what the rules see.
	_, out, raw = callProfileProbe(t, group, `{"urls":["https://www.youtube.com/"],"process":"C:\\Apps\\blocked.exe"}`)
	assert.Equal(t, "blocked", out.Route, raw)
	assert.Equal(t, "reserve_blocked", out.Code)

	remote.kind = C.Direct
	_, out, raw = callProfileProbe(t, group, body)
	assert.False(t, out.OK, raw)
	assert.Equal(t, "reserve_direct", out.Code, "DIRECT is no reserve")
}

func TestDesyncProfileProbeRejectsRequests(t *testing.T) {
	proxies := desyncTestProxies()
	candidate := desyncTestOutbound(t, proxies, map[string]any{"name": "desync-sites~split", "tlsrec": "1+s"})
	group := desyncTestGroup(t, proxies, "select", "desync-sites", candidate.Name(), "PASS")
	plain := desyncTestGroup(t, proxies, "select", "plain", "DIRECT", "PASS")
	setDesyncTunnel(t, proxies, [3]string{"MATCH", "", "DIRECT"})

	for _, body := range []string{
		`{}`, `[]`, `{} {}`, `{"url":"https://example.com"}`,
		`{"urls":["http://example.com/"]}`,
		`{"urls":["https://user:pass@example.com/"]}`,
		`{"urls":["/relative"]}`,
		`{"urls":["https://a.test","https://b.test","https://c.test","https://d.test","https://e.test"]}`,
		`{"urls":["https://example.com/"],"target":"104.29.1.1:50003"}`,
		`{"target":"104.29.1.1:50003","process":"Discord.exe"}`,
		`{"target":"not an address"}`,
		`{"urls":["https://example.com/"],"process":"a\nb"}`,
	} {
		code, _, raw := callProfileProbe(t, group, body)
		assert.Equal(t, http.StatusBadRequest, code, "%s: %s", body, raw)
	}
	for _, p := range []C.Proxy{plain, candidate, proxies["DIRECT"]} {
		code, _, raw := callProfileProbe(t, p, `{"urls":["https://example.com/"]}`)
		assert.Equal(t, http.StatusBadRequest, code, "%s: %s", p.Name(), raw)
	}
}

func TestDesyncProfileKind(t *testing.T) {
	udp := &C.Metadata{NetWork: C.UDP}
	server := &routeTestProxy{name: "server", kind: C.Vless, udp: true}
	for _, tc := range []struct {
		p    C.Proxy
		kind string
	}{
		{&routeTestProxy{name: "direct", kind: C.Direct, udp: true}, "direct"},
		{&routeTestProxy{name: "desync", kind: C.Desync, udp: true}, "direct"},
		{&routeTestProxy{name: "reject", kind: C.Reject, udp: true}, "blocked"},
		{&routeTestProxy{name: "pass", kind: C.Pass, udp: true}, "blocked"},
		{&routeTestProxy{name: "tcp-only", kind: C.Socks5}, "no_udp"},
		{server, "remote"},
		{&routeTestProxy{name: "group", kind: C.Selector, udp: true, leaf: server}, "remote"},
	} {
		assert.Equal(t, tc.kind, desyncProfileKind(tc.p, udp), tc.p.Name())
	}
	loop := &routeTestProxy{name: "loop", kind: C.Selector, udp: true}
	loop.leaf = loop
	assert.Equal(t, "unavailable", desyncProfileKind(loop, udp))
}

// voicePeer answers the discovery request on loopback; publicPeer is the
// address the test pretends it has.
type voicePeer struct {
	server     *net.UDPConn
	publicPeer netip.AddrPort
}

func newVoicePeer(t *testing.T, public string) *voicePeer {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n == 74 && binary.BigEndian.Uint16(buf[:2]) == 1 {
				reply := append([]byte(nil), buf[:n]...)
				binary.BigEndian.PutUint16(reply, 2)
				_, _ = server.WriteToUDP(reply, from)
			}
		}
	}()
	return &voicePeer{server: server, publicPeer: netip.MustParseAddrPort(public)}
}

// translatedConn sends what goes to the public address of the peer to its
// loopback address and reports the answers as coming from the public one.
type translatedConn struct {
	*net.UDPConn
	peer *voicePeer
}

func (c *translatedConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if desyncAddrPortOf(addr) == c.peer.publicPeer {
		addr = c.peer.server.LocalAddr()
	}
	return c.UDPConn.WriteTo(b, addr)
}

func (c *translatedConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := c.UDPConn.ReadFrom(b)
	if err == nil && desyncAddrPortOf(from) == c.peer.server.LocalAddr().(*net.UDPAddr).AddrPort() {
		from = net.UDPAddrFromAddrPort(c.peer.publicPeer)
	}
	return n, from, err
}

func (p *voicePeer) packet() (net.PacketConn, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	return &translatedConn{UDPConn: c, peer: p}, nil
}

// The UDP probe of the route runs on the peer of a voice connection that the
// group carries, through the server the rules after the group give.
func TestDesyncProfileProbeUDP(t *testing.T) {
	peer := newVoicePeer(t, "104.29.2.2:50003")
	remote := &routeTestProxy{name: "server", kind: C.Vless, udp: true, packet: peer.packet}
	proxies := desyncTestProxies()
	proxies[remote.name] = remote
	candidate := desyncTestOutbound(t, proxies, map[string]any{"name": "desync-voice~split", "tlsrec": "1+s"})
	group := desyncTestGroup(t, proxies, "select", "desync-voice", candidate.Name(), "PASS")
	setDesyncTunnel(t, proxies,
		[3]string{"PROCESS-NAME", "Discord.exe", "desync-voice"},
		[3]string{"MATCH", "", remote.name},
	)
	voice := &C.Metadata{
		NetWork: C.UDP, Type: C.TUN, Process: "Discord.exe",
		SrcIP: netip.MustParseAddr("198.18.0.1"), SrcPort: 40000,
		DstIP: peer.publicPeer.Addr(), DstPort: peer.publicPeer.Port(),
	}
	body := `{"target":"` + peer.publicPeer.String() + `"}`

	_, out, raw := callProfileProbe(t, group, body)
	assert.Equal(t, "endpoint_changed", out.Code, "no connection to the peer: %s", raw)

	// The group is on PASS: the voice connection went through the server,
	// the rules still lead it to the group.
	observeUDP(t, "voice", voice, remote.name)
	_, out, raw = callProfileProbe(t, group, body)
	require.True(t, out.OK, raw)
	assert.Equal(t, "remote", out.Route)
	require.NotNil(t, out.Sent)
	assert.Equal(t, 12, *out.Sent)
	assert.Equal(t, 12, out.Received)
	assert.Zero(t, out.MaxConsecutiveLoss)
	assert.GreaterOrEqual(t, out.DurationMS, int64(desyncProfileMinMS))

	remote.kind = C.Direct
	_, out, raw = callProfileProbe(t, group, body)
	assert.Equal(t, "reserve_direct", out.Code, raw)
}

// profileResolver gives another address at every lookup and counts them.
type profileResolver struct {
	resolver.Resolver
	calls int
}

func (r *profileResolver) LookupIPv4(context.Context, string) ([]netip.Addr, error) {
	r.calls++
	return []netip.Addr{netip.AddrFrom4([4]byte{198, 51, 100, byte(r.calls)})}, nil
}

func (r *profileResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.LookupIPv4(ctx, host)
}

func (r *profileResolver) Invalid() bool { return true }

func withProfileDNS(t *testing.T, hosts map[string][]string) *profileResolver {
	t.Helper()
	r := &profileResolver{}
	names := trie.New[resolver.HostValue]()
	for name, ips := range hosts {
		value := resolver.HostValue{}
		for _, ip := range ips {
			value.IPs = append(value.IPs, netip.MustParseAddr(ip))
		}
		require.NoError(t, names.Insert(name, value))
	}
	oldResolver, oldHosts := resolver.DefaultResolver, resolver.DefaultHosts
	resolver.DefaultResolver, resolver.DefaultHosts = r, resolver.NewHosts(names)
	t.Cleanup(func() { resolver.DefaultResolver, resolver.DefaultHosts = oldResolver, oldHosts })
	return r
}

// The probe dials the address the route was chosen for. A name no rule had to
// resolve goes to the server as a name.
func TestDesyncProfileProbeDialsTheAddressOfTheRoute(t *testing.T) {
	const host = "service.example.com"
	status := http.StatusNoContent
	var got *C.Metadata
	remote := &routeTestProxy{name: "server", kind: C.WireGuard, udp: true, address: localTLSServer(t, &status, host), dialed: func(m *C.Metadata) { got = m.Clone() }}
	proxies := desyncTestProxies()
	proxies[remote.name] = remote
	candidate := desyncTestOutbound(t, proxies, map[string]any{"name": "sites~split", "tlsrec": "1+s"})
	group := desyncTestGroup(t, proxies, "select", "sites", candidate.Name(), "PASS")
	body := `{"urls":["https://` + host + `/"]}`

	t.Run("address rule", func(t *testing.T) {
		dns := withProfileDNS(t, nil)
		setDesyncTunnel(t, proxies, [3]string{"IP-CIDR", "198.51.100.1/32", remote.name}, [3]string{"MATCH", "", "DIRECT"})
		_, out, raw := callProfileProbe(t, group, body)
		require.True(t, out.OK, raw)
		assert.Equal(t, "198.51.100.1", got.DstIP.String(), "the address the rule matched")
		assert.Equal(t, host, got.Host, "a server that resolves names still gets the name")
		assert.Equal(t, 1, dns.calls)
	})
	t.Run("name rule", func(t *testing.T) {
		dns := withProfileDNS(t, nil)
		setDesyncTunnel(t, proxies, [3]string{"DOMAIN", host, remote.name}, [3]string{"MATCH", "", "DIRECT"})
		_, out, raw := callProfileProbe(t, group, body)
		require.True(t, out.OK, raw)
		assert.Equal(t, host, got.Host)
		assert.False(t, got.DstIP.IsValid(), "resolved here: %s", got.DstIP)
		assert.Zero(t, dns.calls)
	})
	t.Run("hosts", func(t *testing.T) {
		dns := withProfileDNS(t, map[string][]string{host: {"203.0.113.1"}})
		setDesyncTunnel(t, proxies, [3]string{"IP-CIDR", "203.0.113.0/24", remote.name}, [3]string{"MATCH", "", "DIRECT"})
		_, out, raw := callProfileProbe(t, group, body)
		require.True(t, out.OK, raw)
		assert.Equal(t, "203.0.113.1:443", got.RemoteAddress(), "a connection goes to the address in hosts")
		assert.Zero(t, dns.calls)
	})
}

// The route of a UDP connection is chosen for the peer it has, not for
// another address of its name.
func TestDesyncProfileProbeUDPKeepsThePeer(t *testing.T) {
	peer := newVoicePeer(t, "104.29.2.9:50003")
	var got *C.Metadata
	remote := &routeTestProxy{name: "server", kind: C.WireGuard, udp: true, packet: peer.packet, dialed: func(m *C.Metadata) { got = m.Clone() }}
	proxies := desyncTestProxies()
	proxies[remote.name] = remote
	candidate := desyncTestOutbound(t, proxies, map[string]any{"name": "voice~split", "tlsrec": "1+s"})
	group := desyncTestGroup(t, proxies, "select", "voice", candidate.Name(), "PASS")
	setDesyncTunnel(t, proxies, [3]string{"IP-CIDR", "104.29.2.9/32", remote.name}, [3]string{"MATCH", "", "DIRECT"})
	many := []string{"104.29.2.9"}
	for i := 1; i < 200; i++ {
		many = append(many, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String())
	}
	withProfileDNS(t, map[string][]string{"voice.example.com": many})
	observeUDP(t, "voice", &C.Metadata{
		NetWork: C.UDP, Type: C.TUN, Process: "Discord.exe", Host: "voice.example.com", DNSMode: C.DNSMapping,
		SrcIP: netip.MustParseAddr("198.18.0.1"), SrcPort: 40001, DstIP: peer.publicPeer.Addr(), DstPort: peer.publicPeer.Port(),
	}, group.Name())
	_, out, raw := callProfileProbe(t, group, `{"target":"`+peer.publicPeer.String()+`"}`)
	require.True(t, out.OK, raw)
	assert.Equal(t, peer.publicPeer.String(), got.RemoteAddress())
}
