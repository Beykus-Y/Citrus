package sdk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	D "github.com/miekg/dns"
)

func dnsLifecycleChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + sum>>16
	}
	return ^uint16(sum)
}

// Build a real IPv4/UDP DNS query through the public packet-flow interface.
func pushDNSLifecycleQuery(t *testing.T, flow *PacketFlow, name string) *D.Msg {
	t.Helper()
	m := new(D.Msg)
	m.SetQuestion(name, D.TypeTXT)
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	copy(ip[12:16], []byte{198, 18, 0, 1})
	copy(ip[16:20], []byte{198, 18, 0, 2})
	udp := make([]byte, 8+len(wire))
	binary.BigEndian.PutUint16(udp, 12345)
	binary.BigEndian.PutUint16(udp[2:], 53)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], wire)
	pseudo := append(append([]byte{}, ip[12:20]...), 0, 17)
	pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(udp)))
	sum := dnsLifecycleChecksum(append(pseudo, udp...))
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], sum)
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(udp)))
	binary.BigEndian.PutUint16(ip[10:], dnsLifecycleChecksum(ip))
	packet := append(ip, udp...)
	frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
	if flow.PushBatch(frame) != 1 {
		t.Fatal("DNS query did not enter the packet flow")
	}
	return m
}

func dnsLifecycleConfig(upstream string) string {
	return fmt.Sprintf("mode: direct\nlog-level: silent\ndns:\n  enable: true\n  nameserver: [%s]\ntun:\n  enable: true\n  auto-route: false\n  auto-detect-interface: false\n  dns-hijack: [any:53]\n", upstream)
}

func listenDNSLifecycleTCP(t *testing.T, addr string) *net.TCPListener {
	t.Helper()
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l.(*net.TCPListener)
}

func readDNSLifecycleTCP(t *testing.T, l *net.TCPListener, name string) (net.Conn, *D.Msg) {
	t.Helper()
	_ = l.SetDeadline(time.Now().Add(4 * time.Second))
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var length uint16
	if err := binary.Read(c, binary.BigEndian, &length); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, length)
	if _, err := io.ReadFull(c, wire); err != nil {
		t.Fatal(err)
	}
	m := new(D.Msg)
	if err := m.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	if len(m.Question) != 1 || m.Question[0].Name != name || m.Question[0].Qtype != D.TypeTXT {
		t.Fatalf("unexpected upstream DNS query: %v", m.Question)
	}
	return c, m
}

func requireNoDNSLifecycleTCP(t *testing.T, l *net.TCPListener) {
	t.Helper()
	_ = l.SetDeadline(time.Now().Add(500 * time.Millisecond))
	c, err := l.Accept()
	if c != nil {
		c.Close()
		t.Fatal("old DNS endpoint received a connection after lifecycle returned")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("unexpected accept result: %v", err)
	}
}

func requireFreshDNSLifecycleReply(t *testing.T, flow *PacketFlow, l *net.TCPListener) {
	t.Helper()
	m := pushDNSLifecycleQuery(t, flow, "fresh-reload.test.")
	c, q := readDNSLifecycleTCP(t, l, m.Question[0].Name)
	resp := new(D.Msg)
	resp.SetReply(q)
	resp.Answer = []D.RR{&D.TXT{Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeTXT, Class: D.ClassINET, Ttl: 60}, Txt: []string{"fresh-generation"}}}
	wire, err := resp.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)); err != nil {
		t.Fatal(err)
	}
	found := make(chan error, 1)
	go func() {
		for {
			b, err := flow.ReadBatch(1)
			if err != nil {
				found <- err
				return
			}
			if len(b) < 30 || b[2]>>4 != 4 || b[11] != 17 {
				continue
			}
			off := 2 + int(b[2]&0xf)*4 + 8
			if off > len(b) {
				continue
			}
			answer := new(D.Msg)
			if err = answer.Unpack(b[off:]); err != nil || answer.Id != m.Id || len(answer.Question) != 1 || answer.Question[0].Name != m.Question[0].Name {
				continue
			}
			if len(answer.Answer) != 1 || answer.Answer[0].String() != resp.Answer[0].String() {
				found <- fmt.Errorf("fresh DNS reply: %v", answer)
				return
			}
			found <- nil
			return
		}
	}()
	select {
	case err := <-found:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("fresh DNS query did not return through packet flow")
	}
}

// A real TUN DNS TXT query must not outlive Stop or UpdateConfig. Test an
// already-open TCP exchange and a delayed truncated UDP reply that would
// otherwise create a new TCP connection to the old endpoint after return.
func TestPacketFlowDNSLifecycle(t *testing.T) {
	for _, transport := range []string{"tcp", "udp-truncated"} {
		for _, action := range []string{"stop", "reload"} {
			t.Run(transport+"/"+action, func(t *testing.T) {
				defer Stop()
				var oldTCP *net.TCPListener
				var oldUDP net.PacketConn
				upstream := ""
				if transport == "tcp" {
					oldTCP = listenDNSLifecycleTCP(t, "127.0.0.1:0")
					upstream = "tcp://" + oldTCP.Addr().String()
				} else {
					var err error
					oldUDP, err = net.ListenPacket("udp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer oldUDP.Close()
					upstream = "udp://" + oldUDP.LocalAddr().String()
				}
				flow, err := StartPacketFlow(dnsLifecycleConfig(upstream))
				if err != nil {
					t.Fatal(err)
				}
				const name = "old-reload.test."
				pushDNSLifecycleQuery(t, flow, name)
				var activeTCP net.Conn
				var peer net.Addr
				var query *D.Msg
				if oldTCP != nil {
					activeTCP, query = readDNSLifecycleTCP(t, oldTCP, name)
				} else {
					var buf [2048]byte
					_ = oldUDP.SetReadDeadline(time.Now().Add(4 * time.Second))
					n, addr, err := oldUDP.ReadFrom(buf[:])
					if err != nil {
						t.Fatal(err)
					}
					peer = addr
					query = new(D.Msg)
					if err := query.Unpack(buf[:n]); err != nil {
						t.Fatal(err)
					}
					if len(query.Question) != 1 || query.Question[0].Name != name || query.Question[0].Qtype != D.TypeTXT {
						t.Fatalf("unexpected UDP query: %v", query.Question)
					}
				}
				var fresh *net.TCPListener
				if action == "stop" {
					if err := Stop(); err != nil || State() != "stopped" {
						t.Fatalf("Stop: %s %v", State(), err)
					}
				} else {
					fresh = listenDNSLifecycleTCP(t, "127.0.0.1:0")
					if err := UpdateConfig(dnsLifecycleConfig("tcp://" + fresh.Addr().String())); err != nil || State() != "running" {
						t.Fatalf("UpdateConfig: %s %v", State(), err)
					}
				}
				if activeTCP != nil {
					_ = activeTCP.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
					var b [1]byte
					if _, err := activeTCP.Read(b[:]); !errors.Is(err, io.EOF) {
						t.Fatalf("old upstream TCP still active: %v", err)
					}
					activeTCP.Close()
				} else {
					// The TCP listener did not exist before Stop/reload returned.
					oldTCP = listenDNSLifecycleTCP(t, oldUDP.LocalAddr().String())
					reply := new(D.Msg)
					reply.SetReply(query)
					reply.Truncated = true
					wire, err := reply.Pack()
					if err != nil {
						t.Fatal(err)
					}
					if _, err := oldUDP.WriteTo(wire, peer); err != nil {
						t.Fatal(err)
					}
				}
				requireNoDNSLifecycleTCP(t, oldTCP)
				if fresh != nil {
					requireFreshDNSLifecycleReply(t, flow, fresh)
				}
			})
		}
	}
}
