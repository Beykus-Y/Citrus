package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/Nemu-x/desync"
)

// desyncRedial replaces the connection of a desyncConn once, when the fake
// turned out to reach the server (desync.ErrFakeReachedServer): the server got
// the decoy in place of the ClientHello, so this connection is lost, and the
// library sends the next ones to that network without a decoy. The first
// connections to a close server would all fail otherwise.
//
// What the application wrote is sent again, which is safe only because none of
// it but the ClientHello can have left on the first connection. One write may
// hold the hello and data after it, TLS 1.3 early data (0-RTT) above all, which
// a server must not get twice. The library writes that data after the verdict
// on the fake, and reports ErrFakeReachedServer before it, so the data has not
// left when the error is seen; TestDesyncLinuxEarlyDataOnce checks this on the
// wire. That nothing was read yet would prove nothing here.
//
// The redial is over, one way or the other, as soon as the hello was sent,
// bytes were read by the application, or the first write was no TLS handshake;
// the connection never changes after that.
//
// Until then a read is not handed to the application while the hello is being
// written, since it may be the server's answer to the decoy, and the relay may
// not read the socket directly.
type desyncRedial struct {
	// dial connects to address, the one of the lost connection, with a new
	// socket and the options of the first dial.
	dial func(ctx context.Context, address string) (transformed, socket net.Conn, err error)
	// track registers the new socket with the loop detection.
	track func(net.Conn) (release func())
	name  string

	writeMu sync.Mutex  // one writer until the hello is sent
	settled atomic.Bool // the connection is final; set with mu held

	mu       sync.Mutex
	changed  chan struct{} // closed and replaced on every change below
	writing  bool          // the hello is being written, or sent again
	replaced bool          // the first connection was given up
	failed   error         // the second one was not established
	closed   bool
	hello    []byte // what the application wrote so far
	release  func()

	readDeadline, writeDeadline time.Time
}

const (
	tlsRecordHandshake = 0x16
	// maxRedialHello bounds the copy of the hello. The library sends or
	// refuses a hello well before.
	maxRedialHello = 128 << 10
)

// broadcast is called with mu held.
func (r *desyncRedial) broadcast() {
	close(r.changed)
	r.changed = make(chan struct{})
}

// settle is called with mu held.
func (r *desyncRedial) settle() {
	r.hello = nil
	r.settled.Store(true)
	r.broadcast()
}

// current returns the connection in use.
func (c *desyncConn) current() (transformed, socket net.Conn) {
	r := c.redial
	if r == nil || r.settled.Load() {
		return c.Conn, c.socket
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return c.Conn, c.socket
}

func (c *desyncConn) writeRedial(p []byte) (int, error) {
	r := c.redial
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return 0, net.ErrClosed
	}
	if len(r.hello) == 0 && p[0] != tlsRecordHandshake || len(r.hello)+len(p) > maxRedialHello {
		r.settle()
	}
	conn := c.Conn
	if r.settled.Load() {
		r.mu.Unlock()
		return conn.Write(p)
	}
	r.hello = append(r.hello, p...)
	r.writing = true
	r.mu.Unlock()

	n, err := conn.Write(p)

	if errors.Is(err, desync.ErrFakeReachedServer) {
		return c.redialAndWrite(n, len(p), err)
	}
	sent := err != nil
	if tc, ok := conn.(interface{ FakeTTL() (int, bool) }); ok {
		ttl, _ := tc.FakeTTL()
		sent = sent || ttl != 0
	}
	r.mu.Lock()
	r.writing = false
	if sent {
		r.settle()
	} else {
		r.broadcast() // the hello is incomplete: nothing was sent
	}
	r.mu.Unlock()
	return n, err
}

// redialAndWrite replaces the connection and writes the hello again. It is the
// only attempt: whatever fails now is the result. n is what the failed write
// of size bytes returned.
func (c *desyncConn) redialAndWrite(n, size int, cause error) (int, error) {
	r := c.redial
	address := c.socket.RemoteAddr().String()
	transformed, socket, err := r.connect(address)
	if err != nil {
		err = fmt.Errorf("%w; second connection: %w", cause, err)
		r.mu.Lock()
		r.writing, r.replaced, r.failed = false, true, err
		r.settle()
		r.mu.Unlock()
		log.Debugln("[desync] %s: %s: %v", r.name, address, err)
		return n, err
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = transformed.Close()
		return n, net.ErrClosed
	}
	c.Conn, c.socket = transformed, socket
	r.replaced = true
	r.release = r.track(socket)
	_ = transformed.SetReadDeadline(r.readDeadline)
	_ = transformed.SetWriteDeadline(r.writeDeadline)
	hello := r.hello
	r.mu.Unlock()
	log.Debugln("[desync] %s: the fake reached %s, connected again", r.name, address)

	n, err = transformed.Write(hello)
	// Earlier writes were reported already. What this one sent counts also
	// when it failed: it may include data that follows the hello.
	n = max(n-(len(hello)-size), 0)

	r.mu.Lock()
	r.writing = false
	r.settle()
	r.mu.Unlock()
	return n, err
}

// connect dials within the time of an ordinary dial. The write deadline of the
// connection, also when it changes meanwhile, and Close end it earlier.
func (r *desyncRedial) connect(address string) (transformed, socket net.Conn, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), C.DefaultTCPTimeout)
	defer cancel()
	type result struct {
		transformed, socket net.Conn
		err                 error
	}
	done := make(chan result, 1)
	go func() {
		t, s, err := r.dial(ctx, address)
		done <- result{t, s, err}
	}()
	abandon := func(err error) (net.Conn, net.Conn, error) {
		cancel()
		go func() {
			if late := <-done; late.err == nil {
				_ = late.transformed.Close()
			}
		}()
		return nil, nil, err
	}
	for {
		r.mu.Lock()
		closed, changed, deadline := r.closed, r.changed, r.writeDeadline
		r.mu.Unlock()
		if closed {
			return abandon(net.ErrClosed)
		}
		expired, stop := deadlineTimer(deadline)
		select {
		case d := <-done:
			stop()
			return d.transformed, d.socket, d.err
		case <-changed:
			stop()
		case <-expired:
			return abandon(os.ErrDeadlineExceeded)
		}
	}
}

// deadlineTimer returns a channel that fires at t, never for the zero time.
func deadlineTimer(t time.Time) (<-chan time.Time, func()) {
	if t.IsZero() {
		return nil, func() {}
	}
	timer := time.NewTimer(time.Until(t))
	return timer.C, func() { timer.Stop() }
}

func (c *desyncConn) readRedial(p []byte) (int, error) {
	r := c.redial
	for {
		_, socket := c.current()
		n, err := socket.Read(p)
		again, waitErr := r.afterRead(func() bool { return c.socket != socket })
		if waitErr != nil {
			return 0, waitErr
		}
		if !again {
			return n, err
		}
	}
}

// afterRead decides about the result of a read: it belongs to the application,
// or to a connection that was given up and is dropped (again). It waits while
// the hello is being written. replaced is called with mu held.
func (r *desyncRedial) afterRead(replaced func() bool) (again bool, err error) {
	for {
		r.mu.Lock()
		if r.closed && r.writing {
			r.mu.Unlock()
			return false, net.ErrClosed
		}
		if !r.writing {
			defer r.mu.Unlock()
			if r.failed != nil {
				return false, r.failed
			}
			if replaced() {
				return true, nil
			}
			if !r.settled.Load() {
				r.settle() // the application has read from this connection
			}
			return false, nil
		}
		changed, deadline := r.changed, r.readDeadline
		r.mu.Unlock()
		expired, stop := deadlineTimer(deadline)
		select {
		case <-changed:
			stop()
		case <-expired:
			return false, os.ErrDeadlineExceeded
		}
	}
}

// setDeadline applies a deadline to the connection in use and keeps it for the
// second one.
func (c *desyncConn) setDeadline(t time.Time, read, write bool, set func(net.Conn) error) error {
	r := c.redial
	if r == nil || r.settled.Load() {
		return set(c.Conn)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return net.ErrClosed
	}
	if read {
		r.readDeadline = t
	}
	if write {
		r.writeDeadline = t
	}
	r.broadcast()
	if err := set(c.Conn); err != nil && !r.writing {
		return err // while writing, the first connection may be closed already
	}
	return nil
}

func (c *desyncConn) SetDeadline(t time.Time) error {
	return c.setDeadline(t, true, true, func(conn net.Conn) error { return conn.SetDeadline(t) })
}

func (c *desyncConn) SetReadDeadline(t time.Time) error {
	return c.setDeadline(t, true, false, func(conn net.Conn) error { return conn.SetReadDeadline(t) })
}

func (c *desyncConn) SetWriteDeadline(t time.Time) error {
	return c.setDeadline(t, false, true, func(conn net.Conn) error { return conn.SetWriteDeadline(t) })
}

func (c *desyncConn) Close() error {
	r := c.redial
	if r == nil {
		return c.Conn.Close()
	}
	r.mu.Lock()
	conn, release := c.Conn, r.release
	r.release = nil
	if !r.closed {
		r.closed = true
		r.broadcast()
	}
	r.mu.Unlock()
	if release != nil {
		release()
	}
	return conn.Close()
}

func (c *desyncConn) LocalAddr() net.Addr {
	_, socket := c.current()
	return socket.LocalAddr()
}

func (c *desyncConn) RemoteAddr() net.Addr {
	_, socket := c.current()
	return socket.RemoteAddr()
}

// ReaderReplaceable implements network.ReaderWithUpstream
func (c *desyncConn) ReaderReplaceable() bool {
	return c.redial == nil || c.redial.settled.Load()
}

// ReaderPossiblyReplaceable implements network.ReaderPossiblyReplaceable: the
// relay asks again after each read until the connection is final.
func (c *desyncConn) ReaderPossiblyReplaceable() bool { return !c.ReaderReplaceable() }
