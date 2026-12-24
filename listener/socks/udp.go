package socks

import (
	"context"
	"io"
	"net"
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
	packetConn net.PacketConn
	addr       string
	closed     atomic.Bool
	managed    io.Closer
}

// RawAddress implements C.Listener
func (l *UDPListener) RawAddress() string {
	return l.addr
}

// Address implements C.Listener
func (l *UDPListener) Address() string {
	return l.packetConn.LocalAddr().String()
}

// Close implements C.Listener
func (l *UDPListener) Close() error {
	l.closed.Store(true)
	if l.managed != nil {
		return l.managed.Close()
	}
	return l.packetConn.Close()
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
	open := func(addr string) (net.PacketConn, error) {
		l, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err == nil {
			if e := sockopt.UDPReuseaddr(l); e != nil {
				log.Warnln("Failed to Reuse UDP Address: %s", e)
			}
		}
		return l, err
	}
	l, err := open(config.Listen)
	if err != nil {
		return nil, err
	}

	sl := &UDPListener{
		packetConn: l,
		addr:       config.Listen,
	}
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

	serve := func(l net.PacketConn, tunnel C.Tunnel, closed func() bool) {
		conn := N.NewEnhancePacketConn(l)
		go func() {
			for {
				data, put, remoteAddr, err := conn.WaitReadFrom()
				if err != nil {
					if put != nil {
						put()
					}
					if closed() {
						break
					}
					continue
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
				handleSocksUDP(l, tunnel, data, put, remoteAddr, packetAdditions...)
			}
		}()

	}
	if hook := packetHook.Load(); hook != nil {
		sl.managed = (*hook)(l, tunnel, open, serve)
	} else {
		serve(l, tunnel, sl.closed.Load)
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

// PacketListenerHook lets a host rebind a socket on network changes. Each
// receive loop owns an immutable socket and dispatcher; the standalone
// listener starts its ordinary single loop when the hook is nil.
type PacketListenerHook func(net.PacketConn, C.Tunnel, func(string) (net.PacketConn, error), func(net.PacketConn, C.Tunnel, func() bool)) io.Closer

var packetHook atomic.Pointer[PacketListenerHook]

func SetPacketListenerHook(f PacketListenerHook) {
	if f == nil {
		packetHook.Store(nil)
		return
	}
	packetHook.Store(&f)
}
