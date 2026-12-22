package sudoku

import (
	"net"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/authevent"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/fallback"
	"github.com/metacubex/mihomo/listener/inner"
)

// relayFallback relays raw to the fallback address under the limits of
// l.fallbacks (fallback.Limiter, fallback.IdleTimeout).
func (l *Listener) relayFallback(wrapper, raw net.Conn, tunnel C.Tunnel, replay bool) {
	defer raw.Close()
	if wrapper != raw {
		defer wrapper.Close()
	}
	r, ok := l.fallbacks.Acquire(raw)
	if !ok {
		return
	}
	defer l.fallbacks.Release(r)
	backend, err := inner.HandleTcp(tunnel, l.fallback, "")
	if err != nil {
		return
	}
	defer backend.Close()
	if !l.fallbacks.Attach(r, backend) {
		return
	}
	_ = raw.SetDeadline(time.Time{})
	_ = backend.SetDeadline(time.Time{})
	idle := fallback.NewIdleGuard(fallback.IdleTimeout, raw, backend)
	defer idle.Stop()
	if replay {
		relayToFallback(wrapper, idle.Wrap(raw), idle.Wrap(backend))
	} else {
		N.Relay(idle.Wrap(wrapper), idle.Wrap(backend))
	}
}

// rejectV2 takes a connection that failed the version 2 handshake and is not
// served as HTTP, with what it sent: an auth event, then the fallback under
// the same limits as version 1's, or the end of it.
func (l *Listener) rejectV2(c net.Conn, sent []byte, tunnel C.Tunnel) {
	if len(sent) > 0 { // one that sent nothing tried no credentials
		local := c.LocalAddr()
		if local != nil && local.Network() == "httpht" { // a session over HTTP names no socket
			local = l.listener.Addr()
		}
		authevent.EmitAddr("sudoku", authevent.ReasonRejectedHandshake, local, c.RemoteAddr())
	}
	if l.fallback == "" {
		_ = c.Close()
		return
	}
	l.relayFallback(&sentConn{Conn: c, sent: sent}, c, tunnel, true)
}

// sentConn gives relayToFallback what its connection sent during the
// version 2 handshake.
type sentConn struct {
	net.Conn
	sent []byte
}

func (c *sentConn) GetBufferedAndRecorded() []byte { return c.sent }
