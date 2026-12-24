package sing_tun

import (
	"context"
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/log"

	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing-tun/ping"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

func (h *ListenerHandler) PrepareConnection(network string, source M.Socksaddr, destination M.Socksaddr, routeContext tun.DirectRouteContext, timeout time.Duration) (tun.DirectRouteDestination, error) {
	return h.prepareConnection(network, source, destination, func(ctx context.Context) (tun.DirectRouteDestination, error) {
		return ping.ConnectDestination(ctx, log.SingLogger, dialer.ICMPControl(destination.Addr), destination.Addr, routeContext, timeout)
	})
}

// The returned ICMP destination keeps ctx for its full lifetime (not merely
// the call that opens it). Tests can model the unprivileged socket without raw-IP privileges.
func (h *ListenerHandler) prepareConnection(network string, source, destination M.Socksaddr, connect func(context.Context) (tun.DirectRouteDestination, error)) (tun.DirectRouteDestination, error) {
	switch network {
	case N.NetworkICMP: // our fork only send those type to PrepareConnection now
		_, done, ok := h.bindWork(context.Background(), nil)
		if !ok {
			return nil, context.Canceled
		}
		defer finishWork(done)
		if h.DisableICMPForwarding || h.skipPingForwardingByAddr(destination.Addr) { // skip if ICMP handling is disabled or other condition
			log.Infoln("[ICMP] %s %s --> %s using fake ping echo", network, source, destination)
			return nil, nil
		}
		log.Infoln("[ICMP] %s %s --> %s using DIRECT", network, source, destination)
		directRouteDestination, err := connect(h.pingContext())
		if err != nil {
			log.Warnln("[ICMP] failed to connect to %s", destination)
			return nil, err
		}
		log.Debugln("[ICMP] success connect to %s", destination)
		return directRouteDestination, nil
	}
	return nil, nil
}

func (h *ListenerHandler) skipPingForwardingByAddr(addr netip.Addr) bool {
	for _, prefix := range h.Inet4Address { // skip in interface ipv4 range
		if prefix.Contains(addr) {
			return true
		}
	}
	for _, prefix := range h.Inet6Address { // skip in interface ipv6 range
		if prefix.Contains(addr) {
			return true
		}
	}
	if resolver.IsFakeIP(addr) { // skip in fakeIp pool
		return true
	}
	return false
}

// An unprivileged ping destination uses its context after PrepareConnection
// returns. Tie it to the TUN listener, never to the setup call's work token.
func (h *ListenerHandler) pingContext() context.Context {
	if h.lifetime != nil {
		return h.lifetime
	}
	return context.Background()
}
