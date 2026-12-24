package tunnel

import (
	"context"
	"io"
	"net"
	"sync"
)

type dnsRunKey struct{}

// CaptureDNSContext pins a DNS request to the embedded data-plane generation.
// In CLI mode it is a no-op. Detached cache refresh, resolver singleflight,
// and transport fallback use the captured value rather than the next run.
func CaptureDNSContext(ctx context.Context) context.Context {
	if ctx.Value(dnsRunKey{}) != nil {
		return ctx
	}
	if r := embeddedFlows.Load(); r != nil {
		return context.WithValue(ctx, dnsRunKey{}, r)
	}
	return ctx
}

// BindDNSContext retains DNS work until it returns, including work that does
// not go via a normal tracked TCP/UDP outbound. It rejects a stopped run before
// any DNS client can read routing state or create a socket.
func BindDNSContext(ctx context.Context) (context.Context, func(), error) {
	ctx = CaptureDNSContext(ctx)
	r, _ := ctx.Value(dnsRunKey{}).(*embeddedFlowRun)
	if r == nil {
		return ctx, func() {}, nil
	}
	if err := ctx.Err(); err != nil {
		return ctx, nil, err
	}
	release, ok := r.acquire(nil)
	if !ok {
		return ctx, nil, context.Canceled
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.context(), cancel)
	return ctx, func() {
		stop()
		cancel()
		release()
	}, nil
}

// EmbeddedDNSContext lets the DNS clients retain detached work only for an
// embedded generation, while keeping their standalone cancellation behavior.
func EmbeddedDNSContext(ctx context.Context) bool {
	_, ok := ctx.Value(dnsRunKey{}).(*embeddedFlowRun)
	return ok
}

// A pooled DNS socket has its own lifetime beyond the request that opened it.
// Release on an ordinary Close or cancellation, whichever wins; wait for its
// real Close before reporting a drained scope.
type dnsClose func() error

func (r *embeddedFlowRun) ownDNS(c io.Closer) (dnsClose, bool) {
	release, ok := r.acquire(nil)
	if !ok {
		return nil, false
	}
	closeOnce := sync.OnceValue(func() error { defer release(); return c.Close() })
	stop := context.AfterFunc(r.ctx, func() { _ = closeOnce() })
	return func() error { stop(); return closeOnce() }, true
}

type embeddedDNSConn struct {
	net.Conn
	socket dnsClose
}

func (c *embeddedDNSConn) Close() error { return c.socket() }

// Preserve the PacketConn shape for miekg/dns: UDP otherwise becomes TCP.
type embeddedDNSUDPConn struct {
	*embeddedDNSConn
	packet net.PacketConn
}

func (c *embeddedDNSUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.packet.ReadFrom(p)
}
func (c *embeddedDNSUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.packet.WriteTo(p, addr)
}

// Keep all of net.UDPConn's optional OOB methods for the QUIC fast path.
type embeddedDNSRawUDP struct {
	*net.UDPConn
	socket dnsClose
}

func (c *embeddedDNSRawUDP) Close() error { return c.socket() }

type embeddedDNSPacketConn struct {
	net.PacketConn
	socket dnsClose
}

func (c *embeddedDNSPacketConn) Close() error { return c.socket() }

func ownDNSConn(ctx context.Context, c net.Conn, err error) (net.Conn, error) {
	r, _ := ctx.Value(dnsRunKey{}).(*embeddedFlowRun)
	if r == nil || c == nil || err != nil {
		return c, err
	}
	s, ok := r.ownDNS(c)
	if !ok {
		_ = c.Close()
		return nil, context.Canceled
	}
	if udp, ok := c.(*net.UDPConn); ok {
		return &embeddedDNSRawUDP{UDPConn: udp, socket: s}, nil
	}
	owned := &embeddedDNSConn{Conn: c, socket: s}
	if pc, ok := c.(net.PacketConn); ok {
		return &embeddedDNSUDPConn{embeddedDNSConn: owned, packet: pc}, nil
	}
	return owned, nil
}

func ownDNSPacketConn(ctx context.Context, c net.PacketConn, err error) (net.PacketConn, error) {
	r, _ := ctx.Value(dnsRunKey{}).(*embeddedFlowRun)
	if r == nil || c == nil || err != nil {
		return c, err
	}
	s, ok := r.ownDNS(c)
	if !ok {
		_ = c.Close()
		return nil, context.Canceled
	}
	if udp, ok := c.(*net.UDPConn); ok {
		return &embeddedDNSRawUDP{UDPConn: udp, socket: s}, nil
	}
	return &embeddedDNSPacketConn{PacketConn: c, socket: s}, nil
}
