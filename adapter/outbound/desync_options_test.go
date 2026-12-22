package outbound

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// desyncDNSStub answers every lookup with ips and err and counts the calls.
type desyncDNSStub struct {
	*fixedResolver
	ips   []netip.Addr
	err   error
	calls atomic.Int64
}

func (r *desyncDNSStub) LookupIP(context.Context, string) ([]netip.Addr, error) {
	r.calls.Add(1)
	return r.ips, r.err
}

func (r *desyncDNSStub) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.LookupIP(ctx, host)
}

func (r *desyncDNSStub) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.LookupIP(ctx, host)
}

// desyncDNSSet is the default resolver as the DNS module sets it, with its
// main resolver.
type desyncDNSSet struct {
	*desyncDNSStub
	main resolver.Resolver
}

func (s desyncDNSSet) Main() resolver.Resolver { return s.main }

func withDNS(t *testing.T, direct, main resolver.Resolver) {
	t.Helper()
	oldDirect, oldDefault, oldV6 := resolver.DirectHostResolver, resolver.DefaultResolver, resolver.DisableIPv6
	resolver.DirectHostResolver, resolver.DefaultResolver, resolver.DisableIPv6 = direct, main, true
	t.Cleanup(func() {
		resolver.DirectHostResolver, resolver.DefaultResolver, resolver.DisableIPv6 = oldDirect, oldDefault, oldV6
	})
}

// dns-fallback asks nameserver once when direct-nameserver has no address,
// for TCP and UDP, and only then.
func TestDesyncDNSFallback(t *testing.T) {
	loopback := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	for _, tc := range []struct {
		name      string
		enabled   bool
		directErr error
		directIPs []netip.Addr
		ok        bool
		fallback  bool
	}{
		{"no address", true, resolver.ErrIPNotFound, nil, true, true},
		{"empty answer", true, nil, nil, true, true},
		{"without the option", false, resolver.ErrIPNotFound, nil, false, false},
		{"direct-nameserver answers", true, nil, loopback, true, false},
		{"refused lookup stays an error", true, errors.New("upstream refused the query"), nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()
			direct := &desyncDNSStub{fixedResolver: &fixedResolver{}, ips: tc.directIPs, err: tc.directErr}
			main := &desyncDNSStub{fixedResolver: &fixedResolver{}, ips: loopback}
			withDNS(t, direct, main)

			d := newTestDesync(t, DesyncOption{TLSRec: "1+s", DNSFallback: tc.enabled})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			m := &C.Metadata{NetWork: C.TCP, Host: "blocked.youtube.test", DstPort: uint16(ln.Addr().(*net.TCPAddr).Port)}
			conn, err := d.DialContext(ctx, m)
			if tc.ok {
				require.NoError(t, err)
				conn.Close()
			} else {
				require.Error(t, err)
			}
			assert.Equal(t, tc.fallback, main.calls.Load() > 0, "nameserver asked")

			udp := &C.Metadata{NetWork: C.UDP, Host: "blocked.youtube.test", DstPort: 3478}
			err = d.ResolveUDP(ctx, udp)
			if tc.ok {
				require.NoError(t, err)
				assert.Equal(t, "127.0.0.1", udp.DstIP.String())
			} else {
				require.Error(t, err)
			}
			if tc.fallback {
				assert.EqualValues(t, 2, d.dnsFallbacks.Load())
			} else {
				assert.EqualValues(t, 0, d.dnsFallbacks.Load())
			}
		})
	}
}

func TestDesyncDNSFallbackScope(t *testing.T) {
	d := newTestDesync(t, DesyncOption{TLSRec: "1+s", DNSFallback: true})
	same := &desyncDNSStub{fixedResolver: &fixedResolver{}}
	withDNS(t, same, same)
	assert.False(t, d.shouldFallbackDNS(context.Background(), resolver.ErrIPNotFound), "no direct-nameserver of its own")

	// The DNS module's resolvers: DIRECT has the main one.
	withDNS(t, same, desyncDNSSet{desyncDNSStub: &desyncDNSStub{fixedResolver: &fixedResolver{}}, main: same})
	assert.False(t, d.shouldFallbackDNS(context.Background(), resolver.ErrIPNotFound), "direct-nameserver not set")

	withDNS(t, &desyncDNSStub{fixedResolver: &fixedResolver{}}, &desyncDNSStub{fixedResolver: &fixedResolver{}})
	assert.True(t, d.shouldFallbackDNS(context.Background(), resolver.ErrIPNotFound))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.False(t, d.shouldFallbackDNS(ctx, resolver.ErrIPNotFound), "a cancelled request is not retried")
	assert.False(t, d.shouldFallbackDNS(context.Background(), errors.New("connection refused")), "a connect error is no DNS answer")
	assert.False(t, d.shouldFallbackDNS(context.Background(), nil))
}

// reject-quic refuses UDP/443 before anything is resolved; other UDP and
// DIRECT stay as they are.
func TestDesyncRejectQUIC(t *testing.T) {
	d := newTestDesync(t, DesyncOption{TLSRec: "1+s", RejectQUIC: true})
	m := &C.Metadata{NetWork: C.UDP, Host: "must-not-resolve.invalid", DstPort: 443}
	pc, err := d.ListenPacketContext(context.Background(), m)
	require.NoError(t, err)
	defer pc.Close()
	assert.Equal(t, []string{"desync-test"}, []string(pc.Chains()))
	_, _, err = pc.ReadFrom(make([]byte, 16))
	assert.ErrorIs(t, err, io.EOF)
	assert.False(t, m.Resolved(), "the name was resolved")

	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer server.Close()
	ap := server.LocalAddr().(*net.UDPAddr).AddrPort()
	other, err := d.ListenPacketContext(context.Background(), &C.Metadata{NetWork: C.UDP, DstIP: ap.Addr(), DstPort: ap.Port()})
	require.NoError(t, err)
	defer other.Close()
	_, err = other.WriteTo([]byte("stun"), server.LocalAddr())
	require.NoError(t, err)
	require.NoError(t, server.SetReadDeadline(time.Now().Add(3*time.Second)))
	n, _, err := server.ReadFrom(make([]byte, 16))
	require.NoError(t, err)
	assert.Equal(t, 4, n)

	plain := newTestDesync(t, DesyncOption{TLSRec: "1+s"})
	assert.False(t, plain.rejectQUIC)
}

func TestDesyncMarshalJSONOptions(t *testing.T) {
	d := newTestDesync(t, DesyncOption{TLSRec: "1+s", DNSFallback: true, RejectQUIC: true})
	d.dnsFallbacks.Add(3)
	raw, err := d.MarshalJSON()
	require.NoError(t, err)
	var v struct {
		Desync struct {
			DNSFallback  bool `json:"dns-fallback"`
			DNSFallbacks int  `json:"dns-fallbacks"`
			RejectQUIC   bool `json:"reject-quic"`
			UDP          any  `json:"udp"`
		} `json:"desync"`
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	assert.True(t, v.Desync.DNSFallback)
	assert.Equal(t, 3, v.Desync.DNSFallbacks)
	assert.True(t, v.Desync.RejectQUIC)
	assert.Nil(t, v.Desync.UDP)
}

func TestDesyncOf(t *testing.T) {
	d := newTestDesync(t, DesyncOption{TLSRec: "1+s"})
	assert.Same(t, d, DesyncOf(d))
	assert.Same(t, d, DesyncOf(NewAutoCloseProxyAdapter(d)))
	assert.Nil(t, DesyncOf(NewAutoCloseProxyAdapter(NewDirect())))
	assert.Nil(t, DesyncOf(nil))
	assert.False(t, d.UDPEnabled())
}

func TestDesyncActivityCountsDiscoveryAndMedia(t *testing.T) {
	a := &desyncUDPActivity{}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 19299}
	discovery := make([]byte, 74)
	binary.BigEndian.PutUint16(discovery, 1)
	binary.BigEndian.PutUint16(discovery[2:], 70)
	a.observe(discovery, addr, false)
	binary.BigEndian.PutUint16(discovery, 2)
	a.observe(discovery, addr, true)
	rtcp := make([]byte, 28)
	rtcp[0], rtcp[1] = 0x80, 200 // RTCP sender report: payload type 72 with the marker bit
	a.observe(rtcp, addr, true)
	media := make([]byte, 100)
	media[0], media[1] = 0x80, 120
	a.observe(media, addr, false)
	a.observe(media, addr, true)
	got := a.snapshot()
	require.Len(t, got, 1)
	assert.EqualValues(t, 1, got[0].DiscoveryTX)
	assert.EqualValues(t, 1, got[0].DiscoveryRX)
	assert.EqualValues(t, 1, got[0].MediaTX)
	assert.EqualValues(t, 1, got[0].MediaRX)
	assert.EqualValues(t, 3, got[0].RXPackets)
	assert.EqualValues(t, 202, got[0].RXBytes)

	for port := 20000; port < 20050; port++ {
		a.observe(media, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, false)
	}
	assert.Len(t, a.snapshot(), desyncActivityPeers, "the peer table is bounded")

	a.mu.Lock()
	for _, p := range a.peers {
		p.LastTXMS, p.LastRXMS = 1, 1
	}
	a.mu.Unlock()
	assert.Empty(t, a.snapshot(), "quiet peers are forgotten")
	assert.Empty(t, (*desyncUDPActivity)(nil).snapshot())
}

// The datagrams of an application session are counted; the controller's
// probes (INNER) are not.
func TestDesyncActivityThroughOutbound(t *testing.T) {
	requireUDPFake(t)
	d := newTestDesync(t, DesyncOption{UDP: &DesyncUDPOption{TTL: 4, Repeats: 1, Packets: 1}})
	assert.True(t, d.UDPEnabled())
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer server.Close()
	ap := server.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, tp := range []C.Type{C.TUN, C.INNER} {
		pc, err := d.ListenPacketContext(context.Background(), &C.Metadata{NetWork: C.UDP, Type: tp, DstIP: ap.Addr(), DstPort: ap.Port()})
		require.NoError(t, err)
		_, err = pc.WriteTo([]byte("hello"), server.LocalAddr())
		require.NoError(t, err)
		require.NoError(t, pc.Close())
	}
	raw, err := d.MarshalJSON()
	require.NoError(t, err)
	var v struct {
		Desync struct {
			UDP struct {
				StableBinding bool                   `json:"stable-binding"`
				Activity      []desyncUDPObservation `json:"activity"`
				Binding       any                    `json:"binding"`
			} `json:"udp"`
		} `json:"desync"`
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	require.Len(t, v.Desync.UDP.Activity, 1)
	assert.Equal(t, ap.String(), v.Desync.UDP.Activity[0].Endpoint)
	assert.EqualValues(t, 1, v.Desync.UDP.Activity[0].TXPackets, "the probe was counted")
	assert.False(t, v.Desync.UDP.StableBinding)
	assert.Nil(t, v.Desync.UDP.Binding)
}
