package sdk

import (
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/tunnel"
)

func TestPacketFlowSettings(t *testing.T) {
	dev := &packetDevice{}
	t.Cleanup(func() { _ = dev.Close() })
	options := LC.Tun{
		AutoRoute: true, AutoDetectInterface: true, RecvMsgX: true,
		Stack:        C.TunGvisor,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
	}
	if err := dev.configureTun(&options); err != nil {
		t.Fatal(err)
	}
	if options.AutoRoute || options.AutoDetectInterface || options.RecvMsgX || options.Stack != C.TunMips || options.MTU != 1500 {
		t.Fatal(options)
	}
	var settings packetSettings
	if err := json.Unmarshal([]byte(dev.settings), &settings); err != nil {
		t.Fatal(err)
	}
	if settings.MTU != 1500 || len(settings.DNS) != 2 || settings.DNS[0].String() != "198.18.0.2" || settings.DNS[1].String() != "fdfe:dcba:9876::2" || len(settings.IncludedRoutes) != 4 {
		t.Fatalf("incorrect geometry: %+v", settings)
	}
}
func TestPacketFlowRejectUnsupportedRoute(t *testing.T) {
	for _, opts := range []LC.Tun{
		{MTU: 10000},
		{RouteAddressSet: []string{"remote-dynamic"}},
		{Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/32")}},
		{Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}, RouteExcludeAddress: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24")}},
	} {
		d := &packetDevice{}
		if err := d.configureTun(&opts); err == nil {
			t.Fatalf("accepted invalid cfg %+v", opts)
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPacketFlowZeroValue(t *testing.T) {
	p := &PacketFlow{}
	if p.Settings() != "" || p.PushBatch(nil) != 0 || p.IngressDropped() != 0 || p.EgressDropped() != 0 {
		t.Fatal("zero handle reported active state")
	}
	if _, err := p.ReadBatch(1); err == nil {
		t.Fatal("uninitialized read accepted")
	}
}

func TestPacketFlowLifecycle(t *testing.T) {
	defer Stop()
	yaml := `ipv6: false
mode: rule
dns:
  enable: true
  nameserver:
    - 127.0.0.1:53
tun:
  enable: true
  mtu: 1500
  auto-route: false
  auto-detect-interface: false
rules:
  - MATCH,DIRECT
`
	old, err := StartPacketFlow(yaml)
	if err != nil {
		t.Fatal(err)
	}
	if old.Settings() == "" || State() != "running" {
		t.Fatal("packet flow not started")
	}
	if err := UpdateConfig(strings.Replace(yaml, "mtu: 1500", "mtu: 1600", 1)); err == nil || State() != "running" {
		t.Fatal("geometry change accepted or interrupted old session")
	}
	if err := UpdateConfig(yaml); err != nil {
		t.Fatal(err)
	}
	ready := make(chan error, 1)
	go func() { _, err := old.ReadBatch(1); ready <- err }()
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ready:
		if err == nil {
			t.Fatal("old read still active")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not unblock packet read")
	}
	fresh, err := StartPacketFlow(yaml)
	if err != nil {
		t.Fatal(err)
	}
	if fresh == old || State() != "running" {
		t.Fatal("fresh packet flow not started")
	}
	if old.PushBatch(stalePacket()) != 0 {
		t.Fatal("stale handle accepted packet after restart")
	}
}
func stalePacket() []byte {
	p := make([]byte, 22)
	p[1] = 20
	p[2] = 0x45
	p[5] = 20
	return p
}

func TestPacketFlowUDPSessionLimitOnReload(t *testing.T) {
	defer tunnel.SetTUNUDPSessionLimit(0)
	defer Stop()
	conf := "mode: direct\ndns:\n  enable: true\n  nameserver: [127.0.0.1:53]\ntun:\n  enable: true\n  auto-route: false\n  auto-detect-interface: false\n  udp-session-limit: 3\n"
	flow, err := StartPacketFlow(conf)
	if err != nil {
		t.Fatal(err)
	}
	if got := tunnel.TUNUDPSessionLimit(); got != 3 {
		t.Fatalf("TUN session limit on Start = %d, want 3", got)
	}
	settings := flow.Settings()
	if err := UpdateConfig(strings.Replace(conf, "udp-session-limit: 3", "udp-session-limit: 1", 1)); err != nil {
		t.Fatal(err)
	}
	if got := tunnel.TUNUDPSessionLimit(); got != 1 {
		t.Fatalf("TUN session limit on Reload = %d, want 1", got)
	}
	if flow.Settings() != settings || State() != "running" {
		t.Fatal("changing the session limit recreated the host TUN")
	}
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	// Drive the same core ingress as the platform TUN callback, with a real
	// DIRECT UDP socket. A single packet from the same key must work again
	// after Reset, not merely after a retry opens a new NAT session.
	src := netip.MustParseAddrPort("198.18.0.1:41234")
	send := func(payload string) {
		t.Helper()
		p := &sdkTUNTestPacket{data: []byte(payload), src: net.UDPAddrFromAddrPort(src), reply: make(chan string, 1)}
		dst := server.LocalAddr().(*net.UDPAddr).AddrPort()
		tunnel.Tunnel.HandleUDPPacket(p, &C.Metadata{Type: C.TUN, NetWork: C.UDP, SrcIP: src.Addr(), SrcPort: src.Port(), DstIP: dst.Addr(), DstPort: dst.Port()})
		if err := server.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var buf [64]byte
		n, peer, err := server.ReadFromUDP(buf[:])
		if err != nil || string(buf[:n]) != payload {
			t.Fatalf("first TUN datagram %q: %q, %v", payload, buf[:n], err)
		}
		if _, err := server.WriteToUDP([]byte(payload), peer); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-p.reply:
			if got != payload {
				t.Fatalf("wrong reply: %q", got)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("no reply to first TUN packet")
		}
	}
	send("before-reset")
	if err := ResetNetwork(); err != nil {
		t.Fatal(err)
	}
	send("after-reset")
	if got := tunnel.TUNUDPSessionLimit(); got != 1 {
		t.Fatalf("TUN session limit after Reset = %d, want 1", got)
	}
	if err := UpdateConfig(strings.Replace(conf, "udp-session-limit: 3", "udp-session-limit: 0", 1)); err != nil {
		t.Fatal(err)
	}
	if got := tunnel.TUNUDPSessionLimit(); got != tunnel.DefaultTUNUDPSessionLimit {
		t.Fatalf("TUN session limit after default reload = %d", got)
	}
}

type sdkTUNTestPacket struct {
	data  []byte
	src   net.Addr
	reply chan string
}

func (p *sdkTUNTestPacket) Data() []byte        { return p.data }
func (p *sdkTUNTestPacket) LocalAddr() net.Addr { return p.src }
func (p *sdkTUNTestPacket) Drop()               {}
func (p *sdkTUNTestPacket) WriteBack(b []byte, _ net.Addr) (int, error) {
	p.reply <- string(b)
	return len(b), nil
}
