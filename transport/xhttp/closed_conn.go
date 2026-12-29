package xhttp

import (
	"net"
	"sync/atomic"
	"time"
)

// releasedConn drops the wrapped connection once it is closed. The HTTP/2
// client of net/http keeps a pointer to a closed connection in
// its ping timer (up to 45 s) and idle timer (up to 300 s), and through it the
// whole TLS state.
type releasedConn struct {
	conn          atomic.Pointer[net.Conn]
	local, remote net.Addr
}

func newReleasedConn(conn net.Conn) *releasedConn {
	c := &releasedConn{local: conn.LocalAddr(), remote: conn.RemoteAddr()}
	c.conn.Store(&conn)
	return c
}

func (c *releasedConn) Read(b []byte) (int, error) {
	if conn := c.conn.Load(); conn != nil {
		return (*conn).Read(b)
	}
	return 0, net.ErrClosed
}

func (c *releasedConn) Write(b []byte) (int, error) {
	if conn := c.conn.Load(); conn != nil {
		return (*conn).Write(b)
	}
	return 0, net.ErrClosed
}

// Close keeps the connection reachable until the close is over: a TLS close can
// hang on a dead peer, and the HTTP/2 client then closes NetConn under it.
func (c *releasedConn) Close() error {
	conn := c.conn.Load()
	if conn == nil {
		return net.ErrClosed
	}
	err := (*conn).Close()
	c.conn.Store(nil)
	return err
}

// NetConn is what the HTTP/2 client looks for to abort a hanging TLS close.
func (c *releasedConn) NetConn() net.Conn {
	if conn := c.conn.Load(); conn != nil {
		if tc, ok := (*conn).(interface{ NetConn() net.Conn }); ok {
			return tc.NetConn()
		}
	}
	return nil
}

func (c *releasedConn) LocalAddr() net.Addr  { return c.local }
func (c *releasedConn) RemoteAddr() net.Addr { return c.remote }

func (c *releasedConn) SetDeadline(t time.Time) error {
	if conn := c.conn.Load(); conn != nil {
		return (*conn).SetDeadline(t)
	}
	return net.ErrClosed
}

func (c *releasedConn) SetReadDeadline(t time.Time) error {
	if conn := c.conn.Load(); conn != nil {
		return (*conn).SetReadDeadline(t)
	}
	return net.ErrClosed
}

func (c *releasedConn) SetWriteDeadline(t time.Time) error {
	if conn := c.conn.Load(); conn != nil {
		return (*conn).SetWriteDeadline(t)
	}
	return net.ErrClosed
}
