package dns

import (
	"net"
	"sync"
	"time"
)

// A plain UDP query that got no answer goes out again after udpResendInterval,
// at most udpResendMax times. Without it one lost packet costs the whole
// timeout of the query and ends in an error.
const (
	udpResendInterval = time.Second
	udpResendMax      = 2
)

// resendConn repeats the first datagram written to a UDP connection. The ID and
// the source port stay the same, so whichever answer comes first matches. The
// first write has to finish before: through a proxy it can wait for the
// handshake, and not every packet conn takes two writes at once.
type resendConn struct {
	net.Conn
	packet net.PacketConn // what tells miekg/dns that this is no stream

	sent  sync.Once
	stop  sync.Once
	ended chan struct{}
}

// resendUDP wraps conn, or returns it as it is when it is no packet conn. stop
// ends the repeats; it does not close conn.
func resendUDP(conn net.Conn) (wrapped net.Conn, stop func()) {
	packet, ok := conn.(net.PacketConn)
	if !ok {
		return conn, func() {}
	}
	c := &resendConn{Conn: conn, packet: packet, ended: make(chan struct{})}
	return c, func() { c.stop.Do(func() { close(c.ended) }) }
}

func (c *resendConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err == nil {
		c.sent.Do(func() { go c.resend(append([]byte(nil), b...)) })
	}
	return n, err
}

func (c *resendConn) resend(query []byte) {
	ticker := time.NewTicker(udpResendInterval)
	defer ticker.Stop()
	for i := 0; i < udpResendMax; i++ {
		select {
		case <-c.ended:
			return
		case <-ticker.C:
		}
		select {
		case <-c.ended: // both were ready
			return
		default:
		}
		if _, err := c.Conn.Write(query); err != nil {
			return
		}
	}
}

func (c *resendConn) ReadFrom(b []byte) (int, net.Addr, error) { return c.packet.ReadFrom(b) }

func (c *resendConn) WriteTo(b []byte, addr net.Addr) (int, error) { return c.packet.WriteTo(b, addr) }
