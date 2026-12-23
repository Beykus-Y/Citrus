package sdk

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing_tun"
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

// Exercise the production listener + Mipstack forwarding path, without real
// network access. The fake tunnel only echoes a datagram at the normal core
// handler boundary; the listener performs protocol parsing and IP generation.
type echoPacketTunnel struct{}

func (echoPacketTunnel) HandleTCPConn(net.Conn, *C.Metadata) {}
func (echoPacketTunnel) HandleUDPPacket(p C.UDPPacket, m *C.Metadata) {
	defer p.Drop()
	_, _ = p.WriteBack(p.Data(), m.RawDstAddr)
}
func (echoPacketTunnel) NatTable() C.NatTable                                { return nil }
func (echoPacketTunnel) Providers() map[string]P.ProxyProvider               { return nil }
func (echoPacketTunnel) RuleProviders() map[string]P.RuleProvider            { return nil }
func (echoPacketTunnel) RuleUpdateCallback() *utils.Callback[P.RuleProvider] { return nil }

func checksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
func rawUDP(src, dst netip.Addr, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp, 12345)
	binary.BigEndian.PutUint16(udp[2:], 23456)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	var pseudo []byte
	pseudo = append(pseudo, src.AsSlice()...)
	pseudo = append(pseudo, dst.AsSlice()...)
	if src.Is4() {
		pseudo = append(pseudo, 0, 17)
		pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(udp)))
	} else {
		pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(udp)))
		pseudo = append(pseudo, 0, 0, 0, 17)
	}
	cs := checksum(append(pseudo, udp...))
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], cs)
	if src.Is4() {
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(udp)))
		ip[8], ip[9] = 64, 17
		copy(ip[12:], src.AsSlice())
		copy(ip[16:], dst.AsSlice())
		binary.BigEndian.PutUint16(ip[10:], checksum(ip))
		return append(ip, udp...)
	}
	ip := make([]byte, 40)
	ip[0] = 0x60
	ip[6], ip[7] = 17, 64
	binary.BigEndian.PutUint16(ip[4:], uint16(len(udp)))
	copy(ip[8:], src.AsSlice())
	copy(ip[24:], dst.AsSlice())
	return append(ip, udp...)
}

func TestPacketFlowMipstackUDP(t *testing.T) {
	device := &packetDevice{}
	options := LC.Tun{
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
	}
	if err := device.configureTun(&options); err != nil {
		t.Fatal(err)
	}
	listener, err := sing_tun.NewWithDevice(options, echoPacketTunnel{}, device)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, family := range []struct {
		src, dst string
		header   int
	}{
		{"198.18.0.1", "203.0.113.11", 20},
		{"fdfe:dcba:9876::1", "2001:db8::11", 40},
	} {
		src, dst := netip.MustParseAddr(family.src), netip.MustParseAddr(family.dst)
		payload := []byte("citrus packetflow echo")
		req := rawUDP(src, dst, payload)
		framed := append(binary.BigEndian.AppendUint16(nil, uint16(len(req))), req...)
		if device.PushBatch(framed) != 1 {
			t.Fatal("request dropped")
		}
		result := make(chan []byte, 1)
		go func() { p, _ := device.ReadBatch(1); result <- p }()
		select {
		case p := <-result:
			if len(p) < 2+family.header+8 || int(binary.BigEndian.Uint16(p)) != len(p)-2 {
				t.Fatalf("invalid response: %x", p)
			}
			udp := p[2+family.header:]
			if binary.BigEndian.Uint16(udp) != 23456 || binary.BigEndian.Uint16(udp[2:]) != 12345 || !bytes.Equal(udp[8:], payload) {
				t.Fatalf("wrong echoed response: %x", p)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no response from %s", dst)
		}
	}
}
