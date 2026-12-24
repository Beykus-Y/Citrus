package socks

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/adapter/inbound"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/sockopt"
	C "github.com/metacubex/mihomo/constant"
	authStore "github.com/metacubex/mihomo/listener/auth"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/socks5"
)

type UDPListener struct {
	mu         sync.Mutex
	packetConn net.PacketConn
	addr       string
	actualAddr string
	closed     bool
	readClosed *atomic.Bool
	reopen     func(string) (net.PacketConn, error)
	serve      func(net.PacketConn, *atomic.Bool)
}

// Only SDK listeners register here. The SDK serializes lifecycle calls;
// the map also covers named SOCKS/mixed listeners without reconfiguring their
// TCP endpoints or changing the UDP port (including a dynamically bound port).
var embeddedUDPListeners sync.Map // *UDPListener -> struct{}

// RawAddress implements C.Listener
func (l *UDPListener) RawAddress() string { return l.addr }

// Address implements C.Listener
func (l *UDPListener) Address() string { return l.actualAddr }

func (l *UDPListener) closeReadLocked() error {
	if l.packetConn == nil {
		return nil
	}
	l.readClosed.Store(true)
	err := l.packetConn.Close()
	l.packetConn = nil
	return err
}

func (l *UDPListener) startReadLocked(pc net.PacketConn) {
	l.packetConn = pc
	l.readClosed = &atomic.Bool{}
	l.serve(pc, l.readClosed)
}

// Close implements C.Listener
func (l *UDPListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	embeddedUDPListeners.Delete(l)
	return l.closeReadLocked()
}

// PauseEmbeddedUDP closes old sockets before a new flow generation starts.
// A completed old read may still be unwinding; its immutable socket state
// and bound generation reject it. Kernel receive queues are discarded.
func PauseEmbeddedUDP() {
	embeddedUDPListeners.Range(func(key, _ any) bool {
		l := key.(*UDPListener)
		l.mu.Lock()
		_ = l.closeReadLocked()
		l.mu.Unlock()
		return true
	})
}

// ResumeEmbeddedUDP rebinds the exact endpoint of every retained listener.
// Call after installing the next generation, before publishing ready state.
// A failed bind is propagated to the SDK, which tears down the engine.
func ResumeEmbeddedUDP() error {
	var errs []error
	embeddedUDPListeners.Range(func(key, _ any) bool {
		l := key.(*UDPListener)
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.closed || l.packetConn != nil {
			return true
		}
		pc, err := l.reopen(l.actualAddr)
		if err != nil {
			errs = append(errs, err)
		} else {
			l.startReadLocked(pc)
		}
		return true
	})
	return errors.Join(errs...)
}

func NewUDP(addr string, tunnel C.Tunnel, additions ...inbound.Addition) (*UDPListener, error) {
	return NewUDPWithConfig(defaultConfig(addr), inbound.NewListenConfig(), tunnel, additions...)
}

func NewUDPWithConfig(config LC.AuthServer, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...inbound.Addition) (*UDPListener, error) {
	isDefault := false
	if len(additions) == 0 {
		isDefault = true
		additions = []inbound.Addition{
			inbound.WithInName("DEFAULT-SOCKS"),
			inbound.WithSpecialRules(""),
		}
	}
	reopen := func(addr string) (net.PacketConn, error) {
		pc, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			return nil, err
		}
		if err := sockopt.UDPReuseaddr(pc); err != nil {
			log.Warnln("Failed to Reuse UDP Address: %s", err)
		}
		return pc, nil
	}
	l, err := reopen(config.Listen)
	if err != nil {
		return nil, err
	}
	sl := &UDPListener{addr: config.Listen, actualAddr: l.LocalAddr().String(), reopen: reopen}
	store := config.AuthStore
	if store == nil {
		store = authStore.Nil
	}
	// The same source checks as the TCP listener: the LAN allow/deny lists on the
	// default listeners, and authentication through an open UDP ASSOCIATE,
	// whose user the datagram is relayed as.
	accept := func(l net.PacketConn, remoteAddr net.Addr) (user string, ok bool) {
		applyDefault := isDefault || store == authStore.Default
		allowed, skipAuth := inbound.EvaluateRemoteAddr(remoteAddr)
		if applyDefault && !allowed {
			return "", false
		}
		if store.Authenticator() == nil || (applyDefault && skipAuth) {
			return "", true
		}
		return lookupAssociation(store, l.LocalAddr(), remoteAddr)
	}

	sl.serve = func(l net.PacketConn, readClosed *atomic.Bool) {
		conn := N.NewEnhancePacketConn(l)
		go func() {
			for {
				// Bind before the blocking read, not after decoding/authentication.
				// A paused old read must never acquire a newly installed SDK run.
				bound := tunnel
				if binder, ok := tunnel.(interface{ BindUDPIngress() C.Tunnel }); ok {
					bound = binder.BindUDPIngress()
				}
				data, put, remoteAddr, err := conn.WaitReadFrom()
				if err != nil {
					if put != nil {
						put()
					}
					if readClosed.Load() {
						break
					}
					continue
				}
				if readClosed.Load() {
					if put != nil {
						put()
					}
					break
				}
				user, ok := accept(l, remoteAddr)
				if !ok {
					if put != nil {
						put()
					}
					continue
				}
				packetAdditions := additions
				if user != "" {
					packetAdditions = append(additions[:len(additions):len(additions)], inbound.WithInUser(user))
				}
				handleSocksUDP(l, bound, data, put, remoteAddr, packetAdditions...)
			}
		}()
	}
	sl.startReadLocked(l)
	if embedded, ok := tunnel.(interface{ EmbeddedFlowActive() bool }); ok && embedded.EmbeddedFlowActive() {
		embeddedUDPListeners.Store(sl, struct{}{})
	}

	return sl, nil
}

func handleSocksUDP(pc net.PacketConn, tunnel C.Tunnel, buf []byte, put func(), addr net.Addr, additions ...inbound.Addition) {
	target, payload, err := socks5.DecodeUDPPacket(buf)
	if err != nil {
		// Unresolved UDP packet, return buffer to the pool
		if put != nil {
			put()
		}
		return
	}
	packet := &packet{
		pc:      pc,
		rAddr:   addr,
		payload: payload,
		put:     put,
	}
	tunnel.HandleUDPPacket(inbound.NewPacket(target, packet, C.SOCKS5, additions...))
}
