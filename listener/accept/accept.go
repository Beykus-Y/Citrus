// Package accept holds the Accept call shared by the inbound accept loops.
package accept

import (
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
)

const (
	minDelay = 5 * time.Millisecond
	maxDelay = time.Second
)

// Next returns the next connection of l. It returns an error only once l is
// closed, either net.ErrClosed or closed() reporting true, and the caller then
// ends its loop. Any other error is waited out with the back-off net/http
// uses, so the loop neither spins on it nor stops serving. Temporary() is not
// enough to tell the two apart: on Windows WSAEMFILE and WSAENOBUFS do not
// report Temporary, and a failed handshake listener keeps returning its own
// error, even after Close, hence closed.
func Next(l net.Listener, closed func() bool) (net.Conn, error) {
	var delay time.Duration
	for {
		c, err := l.Accept()
		if err == nil {
			if f := connectionHook.Load(); f != nil {
				wrapped := (*f)(c, closed)
				if wrapped == nil {
					_ = c.Close()
					if closed() {
						return nil, net.ErrClosed
					}
					continue
				}
				c = wrapped
			}
			return c, nil
		}
		if errors.Is(err, net.ErrClosed) || closed() {
			return nil, err
		}
		if delay == 0 {
			delay = minDelay
			log.Warnln("accept on %s: %v", l.Addr(), err)
		} else if delay *= 2; delay > maxDelay {
			delay = maxDelay
		}
		time.Sleep(delay)
	}
}

// SetConnectionHook installs an optional process-owned wrapper for accepted
// inbound connections, before protocol negotiation. A nil result rejects the
// connection. No hook is set by the standalone core.
func SetConnectionHook(h func(net.Conn, func() bool) net.Conn) {
	if h == nil {
		connectionHook.Store(nil)
		return
	}
	connectionHook.Store(&h)
}

var connectionHook atomic.Pointer[func(net.Conn, func() bool) net.Conn]
