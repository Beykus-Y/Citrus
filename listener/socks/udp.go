package socks

import (
	"context"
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
	l, err := lc.ListenPacket(context.Background(), "udp", config.Listen)
	if err != nil {
		return nil, err
	}

	if err := sockopt.UDPReuseaddr(l); err != nil {
		log.Warnln("Failed to Reuse UDP Address: %s", err)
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
	accept := func(remoteAddr net.Addr) (user string, ok bool) {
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
				if sl.closed.Load() {
					break
				}
				continue
			}
			if sl.closed.Load() {
				if put != nil {
					put()
				}
				break
			}
			user, ok := accept(remoteAddr)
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
