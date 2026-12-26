package tunnel_test

// TUN sessions through a desync outbound with udp.stable-binding, by the NAT
// table and the packet sender. The outbound shares sockets towards public
// addresses only, so the peers need some: the test runs where the addresses
// below (RFC 5737) are on an interface and is skipped elsewhere. On Linux:
//
//	ip addr add 203.0.113.1/32 dev lo && ip addr add 203.0.113.2/32 dev lo

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type desyncBindingPacket struct {
	data    []byte
	source  net.Addr
	replies chan string
}

func (p *desyncBindingPacket) Data() []byte        { return p.data }
func (p *desyncBindingPacket) Drop()               {}
func (p *desyncBindingPacket) LocalAddr() net.Addr { return p.source }
func (p *desyncBindingPacket) WriteBack(b []byte, addr net.Addr) (int, error) {
	if len(b) == 74 {
		b = bytes.TrimRight(b[8:], "\x00")
	}
	p.replies <- addr.String() + " " + string(b)
	return len(p.data), nil
}

func TestDesyncBindingTUNSessionOfSeveralPeers(t *testing.T) {
	listen := func(ip string) *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
		if err != nil {
			t.Skipf("%s is not on an interface: %v", ip, err)
		}
		t.Cleanup(func() { _ = c.Close() })
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := c.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if n == 64 && buf[0] == 0 {
					continue // the decoys do not expire on loopback
				}
				answer := []byte(from.String())
				if n == 74 { // as a voice server: the address is in the response
					answer = append(append([]byte{0, 2}, buf[2:8]...), answer...)
					answer = append(answer, make([]byte, 74-len(answer))...)
				}
				_, _ = c.WriteToUDP(answer, from)
			}
		}()
		return c
	}
	voice, other := listen("203.0.113.1"), listen("203.0.113.2")

	proxy, err := adapter.ParseProxy(map[string]any{"name": "voice", "type": "desync",
		"udp": map[string]any{"ttl": 4, "repeats": 1, "packets": 1, "stable-binding": true}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = proxy.Close() })
	setupDirectTunnel(t)
	tunnel.UpdateProxies(map[string]C.Proxy{"DIRECT": proxy}, nil)

	exchange := func(port uint16, to *net.UDPConn, data []byte) string {
		t.Helper()
		dst := to.LocalAddr().(*net.UDPAddr).AddrPort()
		src := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.7"), port)
		p := &desyncBindingPacket{data: data, source: net.UDPAddrFromAddrPort(src), replies: make(chan string, 4)}
		tunnel.Tunnel.HandleUDPPacket(p, &C.Metadata{NetWork: C.UDP, Type: C.TUN, Process: "voice.exe",
			SrcIP: src.Addr(), SrcPort: port, DstIP: dst.Addr(), DstPort: dst.Port()})
		select {
		case reply := <-p.replies:
			peer, mapped, _ := strings.Cut(reply, " ")
			assert.Equal(t, dst.String(), peer, "the application sees the peer it wrote to")
			_, mappedPort, err := net.SplitHostPort(mapped) // the address on lo varies
			require.NoError(t, err)
			return mappedPort
		case <-time.After(2 * time.Second):
			t.Fatalf("no answer from %s to local port %d", dst, port)
			return ""
		}
	}
	discovery := make([]byte, 74)
	binary.BigEndian.PutUint16(discovery, 1)
	binary.BigEndian.PutUint16(discovery[2:], 70)
	discovery[7] = 9

	shared := exchange(40001, voice, discovery)
	assert.NotEqual(t, shared, exchange(40001, other, []byte("other peer")))
	assert.Equal(t, shared, exchange(40001, voice, []byte("media")))
	assert.Equal(t, shared, exchange(40002, voice, discovery), "the application moved to another local socket")

	plain := exchange(40003, voice, []byte("no voice"))
	assert.NotEqual(t, shared, plain)
	assert.Equal(t, plain, exchange(40003, other, []byte("other peer")), "one local socket, one port")
}
