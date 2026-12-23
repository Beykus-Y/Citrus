package sdk

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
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
