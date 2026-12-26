package httpht

import (
	"context"
	"net"
	"sync"
	"time"
)

// lazyConn dials when the first bytes are written.
//
// An http.Transport dials for a request and may then send it over a
// connection that has just become free, which leaves the new one in the pool
// without a byte sent. A Sudoku server takes a client that is silent for a
// second for a probe and hangs up, and a push sent at that moment fails: it
// cannot be repeated, so the whole carried connection breaks. A connection
// that nothing was sent on does not exist here yet.
type lazyConn struct {
	dial   func(ctx context.Context) (net.Conn, error)
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
	dialed chan struct{} // closed once conn and err are set
	conn   net.Conn
	err    error

	mu     sync.Mutex
	closed bool
}

func newLazyConn(ctx context.Context, dial func(ctx context.Context) (net.Conn, error)) *lazyConn {
	c := &lazyConn{dial: dial, dialed: make(chan struct{})}
	// ctx ends with the request that asked for the connection, which another
	// request may be using by then. The transport closes what it gives up.
	c.ctx, c.cancel = context.WithCancel(context.WithoutCancel(ctx))
	return c
}

func (c *lazyConn) Write(p []byte) (int, error) {
	c.once.Do(func() {
		conn, err := c.dial(c.ctx)
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closed {
			if err == nil {
				conn.Close()
			}
			conn, err = nil, net.ErrClosed
		}
		c.conn, c.err = conn, err
		close(c.dialed)
	})
	if c.err != nil {
		return 0, c.err
	}
	return c.conn.Write(p)
}

// Read waits for the first Write.
func (c *lazyConn) Read(p []byte) (int, error) {
	select {
	case <-c.dialed:
	case <-c.ctx.Done():
		return 0, net.ErrClosed
	}
	if c.err != nil {
		return 0, c.err
	}
	return c.conn.Read(p)
}

func (c *lazyConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.cancel()
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

func (c *lazyConn) current() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn
}

func (c *lazyConn) LocalAddr() net.Addr {
	if conn := c.current(); conn != nil {
		return conn.LocalAddr()
	}
	return addr("")
}

func (c *lazyConn) RemoteAddr() net.Addr {
	if conn := c.current(); conn != nil {
		return conn.RemoteAddr()
	}
	return addr("")
}

// The transport sets no deadlines; before the dial there is nothing to set
// them on.
func (c *lazyConn) SetDeadline(t time.Time) error {
	if conn := c.current(); conn != nil {
		return conn.SetDeadline(t)
	}
	return nil
}

func (c *lazyConn) SetReadDeadline(t time.Time) error {
	if conn := c.current(); conn != nil {
		return conn.SetReadDeadline(t)
	}
	return nil
}

func (c *lazyConn) SetWriteDeadline(t time.Time) error {
	if conn := c.current(); conn != nil {
		return conn.SetWriteDeadline(t)
	}
	return nil
}
