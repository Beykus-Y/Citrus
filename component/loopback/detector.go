package loopback

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"

	"github.com/metacubex/mihomo/common/callback"
	"github.com/metacubex/mihomo/common/xsync"
	"github.com/metacubex/mihomo/component/iface"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
)

var disableLoopBackDetector, _ = strconv.ParseBool(os.Getenv("DISABLE_LOOPBACK_DETECTOR"))

func init() {
	if features.CMFA {
		disableLoopBackDetector = true
	}
}

var ErrReject = errors.New("reject loopback connection")

// connKey is the 4-tuple of a DIRECT TCP connection, as seen from its own
// side: local is the source address the kernel chose, remote is the address
// it dialed.
type connKey struct {
	local  netip.AddrPort
	remote netip.AddrPort
}

type Detector struct {
	// connMap holds the 4-tuples of the live DIRECT TCP connections. The
	// source address alone is not enough: the kernel hands the same
	// ephemeral port to connections towards different destinations, so a
	// legitimate local client may share it with a DIRECT connection.
	connMap xsync.Map[connKey, struct{}]
	// localMap counts the live DIRECT TCP connections per local address. It
	// backs the TUN check in CheckConn, where the original destination of a
	// looped connection may no longer be known.
	localMap xsync.Map[netip.AddrPort, int]
	// packetConnMap holds the bound local addresses of the live DIRECT UDP
	// sockets. They are unconnected (one socket talks to any destination),
	// so there is no remote half; the bound address, including its IP when
	// the socket is not bound to the wildcard, is what identifies them.
	packetConnMap xsync.Map[netip.AddrPort, struct{}]
}

func NewDetector() *Detector {
	if disableLoopBackDetector {
		return nil
	}
	return &Detector{}
}

func addrPortOf(addr net.Addr) netip.AddrPort {
	metadata := C.Metadata{}
	if metadata.SetRemoteAddr(addr) != nil {
		return netip.AddrPort{}
	}
	return metadata.AddrPort()
}

func (l *Detector) NewConn(conn C.Conn) C.Conn {
	if l == nil {
		return conn
	}
	release := l.Track(conn)
	if release == nil {
		return conn
	}
	return callback.NewCloseCallbackConn(conn, release)
}

// Track registers conn like NewConn until release is called, for a DIRECT
// connection that takes the place of another one. release is nil when there
// is nothing to release.
func (l *Detector) Track(conn net.Conn) (release func()) {
	if l == nil {
		return nil
	}
	key := connKey{local: addrPortOf(conn.LocalAddr()), remote: addrPortOf(conn.RemoteAddr())}
	if !key.local.IsValid() || !key.remote.IsValid() {
		return nil
	}
	l.connMap.Store(key, struct{}{})
	l.localMap.Compute(key.local, func(n int, _ bool) (int, xsync.ComputeOp) {
		return n + 1, xsync.UpdateOp
	})
	return func() {
		l.connMap.Delete(key)
		l.localMap.Compute(key.local, func(n int, loaded bool) (int, xsync.ComputeOp) {
			if !loaded || n <= 1 {
				return 0, xsync.DeleteOp
			}
			return n - 1, xsync.UpdateOp
		})
	}
}

func (l *Detector) NewPacketConn(conn C.PacketConn) C.PacketConn {
	if l == nil {
		return conn
	}
	connAddr := addrPortOf(conn.LocalAddr())
	if !connAddr.IsValid() {
		return conn
	}
	l.packetConnMap.Store(connAddr, struct{}{})
	return callback.NewCloseCallbackPacketConn(conn, func() {
		l.packetConnMap.Delete(connAddr)
	})
}

// CheckConn reports a loop when the incoming connection described by metadata
// is one of DIRECT's own connections coming back: its source is the local
// address of a live DIRECT connection and its destination is that
// connection's remote address. The destination is the inbound's local address
// (InIP:InPort) when DIRECT dialed a Citrus listener, or the original
// destination (DstIP:DstPort) when the connection was captured transparently
// (tun, tproxy, redir).
//
// The original destination is tried for transparent inbounds only. On a proxy
// inbound it is the target the client asked for, and the source is the
// client's own socket: a UDP one for the QUIC inbounds, whose port number a
// DIRECT TCP connection may well have too, or one TCP connection carrying
// many relays (AnyTLS, mux), whose ephemeral port the kernel may hand to a
// DIRECT connection towards another destination. A local client of either
// kind asking for the target such a DIRECT connection goes to is not a loop.
//
// For TUN the source alone is enough. The system and mixed stacks report their
// internal listener as InIP:InPort, and the sniffer may have replaced DstIP, so
// neither candidate has to equal DIRECT's remote. A TUN source equal to the
// local address of a live DIRECT connection is that connection coming back:
// when DIRECT is bound out, its local address is not one the TUN sees.
func (l *Detector) CheckConn(metadata *C.Metadata) error {
	if l == nil {
		return nil
	}
	src := metadata.SourceAddrPort()
	if !src.IsValid() {
		return nil
	}
	dsts := [...]netip.AddrPort{
		netip.AddrPortFrom(metadata.InIP.Unmap(), metadata.InPort),
		{},
	}
	switch metadata.Type {
	case C.TUN, C.TPROXY, C.REDIR:
		dsts[1] = metadata.AddrPort()
	}
	for _, dst := range dsts {
		if !dst.IsValid() || dst.Port() == 0 {
			continue
		}
		if _, ok := l.connMap.Load(connKey{local: src, remote: dst}); ok {
			return fmt.Errorf("%w to: %s", ErrReject, metadata.RemoteAddress())
		}
	}
	if metadata.Type == C.TUN {
		if _, ok := l.localMap.Load(src); ok {
			return fmt.Errorf("%w to: %s", ErrReject, metadata.RemoteAddress())
		}
	}
	return nil
}

// CheckPacketConn reports a loop when the incoming UDP session comes from a
// local address that a live DIRECT UDP socket is bound to, either exactly or
// through the wildcard address of its family.
//
// The inbounds that carry UDP inside a TCP connection only (VLESS, Trojan,
// AnyTLS, Snell) are skipped: the source there is the client's TCP socket,
// which a DIRECT UDP socket cannot be, and the TCP and UDP port spaces are
// separate, so a local client's TCP port may well have the number of a
// wildcard-bound DIRECT UDP socket.
func (l *Detector) CheckPacketConn(metadata *C.Metadata) error {
	if l == nil {
		return nil
	}
	switch metadata.Type {
	case C.VLESS, C.TROJAN, C.ANYTLS, C.SNELL:
		return nil
	}
	connAddr := metadata.SourceAddrPort()
	if !connAddr.IsValid() {
		return nil
	}

	isLocalIp, err := iface.IsLocalIp(connAddr.Addr())
	if err != nil {
		return err
	}
	if !isLocalIp && !connAddr.Addr().IsLoopback() {
		return nil
	}

	port := connAddr.Port()
	for _, bound := range [...]netip.AddrPort{
		connAddr,
		netip.AddrPortFrom(netip.IPv4Unspecified(), port),
		netip.AddrPortFrom(netip.IPv6Unspecified(), port),
	} {
		if _, ok := l.packetConnMap.Load(bound); ok {
			return fmt.Errorf("%w to: %s", ErrReject, metadata.RemoteAddress())
		}
	}
	return nil
}
