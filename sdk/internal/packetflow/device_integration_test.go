package packetflow

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	_ "github.com/metacubex/mihomo/dns" // initialize the core SystemResolver as SDK startup does
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing_tun"
	D "github.com/miekg/dns"
)

// Exercise the production listener + Mipstack forwarding path, without real
// network access. The fake tunnel only echoes a datagram at the normal core
// handler boundary; the listener performs protocol parsing and IP generation.
type echoPacketTunnel struct{}

func (echoPacketTunnel) HandleTCPConn(conn net.Conn, _ *C.Metadata) {
	defer conn.Close()
	_, _ = io.Copy(conn, conn)
}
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
func transportChecksum(src, dst netip.Addr, protocol byte, segment []byte) uint16 {
	var pseudo []byte
	pseudo = append(pseudo, src.AsSlice()...)
	pseudo = append(pseudo, dst.AsSlice()...)
	if src.Is4() {
		pseudo = append(pseudo, 0, protocol)
		pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(segment)))
	} else {
		pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(segment)))
		pseudo = append(pseudo, 0, 0, 0, protocol)
	}
	cs := checksum(append(pseudo, segment...))
	if cs == 0 {
		cs = 0xffff
	}
	return cs
}
func rawIP(src, dst netip.Addr, protocol byte, payload []byte) []byte {
	if src.Is4() {
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(payload)))
		ip[8], ip[9] = 64, protocol
		copy(ip[12:], src.AsSlice())
		copy(ip[16:], dst.AsSlice())
		binary.BigEndian.PutUint16(ip[10:], checksum(ip))
		return append(ip, payload...)
	}
	ip := make([]byte, 40)
	ip[0] = 0x60
	ip[6], ip[7] = protocol, 64
	binary.BigEndian.PutUint16(ip[4:], uint16(len(payload)))
	copy(ip[8:], src.AsSlice())
	copy(ip[24:], dst.AsSlice())
	return append(ip, payload...)
}
func rawUDPPort(src, dst netip.Addr, port uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp, 12345)
	binary.BigEndian.PutUint16(udp[2:], port)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	binary.BigEndian.PutUint16(udp[6:], transportChecksum(src, dst, 17, udp))
	return rawIP(src, dst, 17, udp)
}
func rawUDP(src, dst netip.Addr, payload []byte) []byte {
	return rawUDPPort(src, dst, 23456, payload)
}
func rawTCP(src, dst netip.Addr, seq, ack uint32, flags byte, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp, 12345)
	binary.BigEndian.PutUint16(tcp[2:], 23456)
	binary.BigEndian.PutUint32(tcp[4:], seq)
	binary.BigEndian.PutUint32(tcp[8:], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:], 65535)
	copy(tcp[20:], payload)
	binary.BigEndian.PutUint16(tcp[16:], transportChecksum(src, dst, 6, tcp))
	return rawIP(src, dst, 6, tcp)
}
func TestPacketFlowMipstackUDP(t *testing.T) {
	device := New(1500)
	options := LC.Tun{MTU: 1500, Stack: C.TunMips,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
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

func readPacketForTest(t *testing.T, device *Device) []byte {
	t.Helper()
	c := make(chan []byte, 1)
	go func() { p, _ := device.ReadBatch(1); c <- p }()
	select {
	case p := <-c:
		if len(p) < 2 || int(binary.BigEndian.Uint16(p)) != len(p)-2 {
			t.Fatalf("invalid packet frame: %x", p)
		}
		return p[2:]
	case <-time.After(5 * time.Second):
		t.Fatal("packet flow read timed out")
		return nil
	}
}

func TestPacketFlowMipstackTCP(t *testing.T) {
	device := New(1500)
	options := LC.Tun{MTU: 1500, Stack: C.TunMips,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
	}
	listener, err := sing_tun.NewWithDevice(options, echoPacketTunnel{}, device)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, family := range []struct {
		src, dst      string
		header, proto int
	}{
		{"198.18.0.1", "203.0.113.11", 20, 9},
		{"fdfe:dcba:9876::1", "2001:db8::11", 40, 6},
	} {
		t.Run(family.src, func(t *testing.T) {
			src, dst := netip.MustParseAddr(family.src), netip.MustParseAddr(family.dst)
			push := func(seq, ack uint32, flags byte, payload []byte) {
				if device.PushBatch(frame(rawTCP(src, dst, seq, ack, flags, payload))) != 1 {
					t.Fatal("dropped TCP packet")
				}
			}
			const clientSeq = 100
			push(clientSeq, 0, 0x02, nil) // SYN
			res := readPacketForTest(t, device)
			if len(res) < family.header+20 || res[family.proto] != 6 {
				t.Fatalf("invalid TCP packet: %x", res)
			}
			synack := res[family.header:]
			if synack[13]&0x12 != 0x12 || binary.BigEndian.Uint32(synack[8:]) != clientSeq+1 {
				t.Fatalf("expected SYN/ACK, got %x", res)
			}
			ack := binary.BigEndian.Uint32(synack[4:]) + 1
			push(clientSeq+1, ack, 0x10, nil)
			payload := []byte("citrus tcp echo")
			push(clientSeq+1, ack, 0x18, payload)
			for i := 0; i < 5; i++ {
				p := readPacketForTest(t, device)
				if len(p) < family.header+20 || p[family.proto] != 6 {
					t.Fatalf("invalid TCP response: %x", p)
				}
				tcp := p[family.header:]
				hlen := int(tcp[12]>>4) * 4
				if hlen > len(tcp) {
					t.Fatal("invalid TCP data offset")
				}
				if bytes.Equal(tcp[hlen:], payload) {
					// Acknowledge the response before opening another flow.
					push(clientSeq+1+uint32(len(payload)), binary.BigEndian.Uint32(tcp[4:])+uint32(len(payload)), 0x10, nil)
					return
				}
			}
			t.Fatal("TCP handshake completed but payload was not echoed")
		})
	}
}

type packetFlowDNSService struct{}

func (packetFlowDNSService) ServeMsg(_ context.Context, m *D.Msg) (*D.Msg, error) {
	out := new(D.Msg)
	out.SetReply(m)
	out.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: m.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60}, A: net.IPv4(203, 0, 113, 99)}}
	return out, nil
}
func TestPacketFlowDNSHijack(t *testing.T) {
	device := New(1500)
	options := LC.Tun{MTU: 1500, Stack: C.TunMips,
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
		Inet6Address: []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
	}
	before := resolver.DefaultService
	resolver.DefaultService = packetFlowDNSService{}
	defer func() { resolver.DefaultService = before }()
	listener, err := sing_tun.NewWithDevice(options, echoPacketTunnel{}, device)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, family := range []struct {
		src, dst      string
		header, proto int
	}{
		{"198.18.0.1", "198.18.0.2", 20, 9},
		{"fdfe:dcba:9876::1", "fdfe:dcba:9876::2", 40, 6},
	} {
		t.Run(family.src, func(t *testing.T) {
			msg := new(D.Msg)
			msg.SetQuestion("citrus.test.", D.TypeA)
			payload, err := msg.Pack()
			if err != nil {
				t.Fatal(err)
			}
			src, dst := netip.MustParseAddr(family.src), netip.MustParseAddr(family.dst)
			if device.PushBatch(frame(rawUDPPort(src, dst, 53, payload))) != 1 {
				t.Fatal("dropped DNS request")
			}
			p := readPacketForTest(t, device)
			if len(p) < family.header+8 || p[family.proto] != 17 || binary.BigEndian.Uint16(p[family.header:]) != 53 {
				t.Fatalf("invalid DNS packet: %x", p)
			}
			reply := new(D.Msg)
			if err = reply.Unpack(p[family.header+8:]); err != nil {
				t.Fatal(err)
			}
			if reply.Id != msg.Id || len(reply.Answer) != 1 || reply.Answer[0].(*D.A).A.String() != "203.0.113.99" {
				t.Fatalf("unexpected DNS response: %s", reply)
			}
		})
	}
}
