package tunnel

import (
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// closeCountingPacketConn is an outbound of which the limiter only closes.
type closeCountingPacketConn struct {
	C.PacketConn
	closed atomic.Int32
}

func (c *closeCountingPacketConn) Close() error {
	c.closed.Add(1)
	return nil
}

// limitedSession returns a session of l, dialed, whose last datagram passed at
// active.
func limitedSession(t *testing.T, l *udpSessionLimiter, active int64) (*udpSession, *closeCountingPacketConn) {
	t.Helper()
	s := &udpSession{limiter: l}
	s.active.Store(active)
	pc := &closeCountingPacketConn{}
	s.open()
	require.True(t, s.attach(pc, &C.Metadata{}))
	return s, pc
}

func TestUDPSessionLimiterClosesLeastRecentlyActive(t *testing.T) {
	l := newUDPSessionLimiter(4)
	_, pc1 := limitedSession(t, l, 40) // the most recently active
	_, pc2 := limitedSession(t, l, 10)
	s3, pc3 := limitedSession(t, l, 20)
	_, pc4 := limitedSession(t, l, 30)
	require.Equal(t, 4, l.count(), "up to the limit nothing is closed")

	_, pc5 := limitedSession(t, l, 50)
	assert.Equal(t, 4, l.count())
	require.Eventually(t, func() bool { return pc2.closed.Load() == 1 }, time.Second, 5*time.Millisecond,
		"the session whose last datagram is the oldest is closed")
	for _, pc := range []*closeCountingPacketConn{pc1, pc3, pc4, pc5} {
		assert.Zero(t, pc.closed.Load())
	}

	// an older session that becomes active again outlives a newer idle one:
	// touch stamps the time since udpSessionClock, later than any stamp above
	s3.touch()
	_, pc6 := limitedSession(t, l, int64(time.Since(udpSessionClock))+1)
	require.Eventually(t, func() bool { return pc4.closed.Load() == 1 }, time.Second, 5*time.Millisecond)
	for _, pc := range []*closeCountingPacketConn{pc1, pc3, pc5, pc6} {
		assert.Zero(t, pc.closed.Load())
	}
}

func TestUDPSessionLimiterClosesInBatches(t *testing.T) {
	l := newUDPSessionLimiter(32)
	conns := make([]*closeCountingPacketConn, 0, 33)
	for i := range 33 {
		_, pc := limitedSession(t, l, int64(i))
		conns = append(conns, pc)
	}
	// a sixteenth of the limit is freed at once: 33 sessions down to 30
	assert.Equal(t, 30, l.count())
	require.Eventually(t, func() bool {
		return conns[0].closed.Load() == 1 && conns[1].closed.Load() == 1 && conns[2].closed.Load() == 1
	}, time.Second, 5*time.Millisecond)
	for _, pc := range conns[3:] {
		assert.Zero(t, pc.closed.Load())
	}
}

func TestUDPSessionClosedWhileDialed(t *testing.T) {
	l := newUDPSessionLimiter(1)
	s := &udpSession{limiter: l}
	s.open()
	s.close() // the limit closed it before its outbound was dialed
	pc := &closeCountingPacketConn{}
	assert.False(t, s.attach(pc, &C.Metadata{}), "the dialed outbound is refused")
	s.release()
	assert.Zero(t, l.count())
}

func TestUDPSessionReleased(t *testing.T) {
	l := newUDPSessionLimiter(4)
	s, pc := limitedSession(t, l, 1)
	s.release()
	s.release()
	assert.Zero(t, l.count())
	assert.Zero(t, pc.closed.Load(), "an ended session is not closed again")
}

func TestUDPSessionOnlyForTUN(t *testing.T) {
	for _, typ := range []C.Type{C.SOCKS5, C.TUNNEL, C.TPROXY, C.VLESS, C.HYSTERIA2} {
		assert.Nil(t, newUDPSession(&C.Metadata{Type: typ}), typ.String())
	}
	s := newUDPSession(&C.Metadata{Type: C.TUN})
	require.NotNil(t, s)
	assert.Same(t, tunUDPSessions, s.limiter)

	// a session that is not limited works through a nil handle
	var none *udpSession
	sender := newPacketSender()
	assert.Same(t, sender, none.wrap(sender))
	none.touch()
	none.open()
	assert.True(t, none.attach(&closeCountingPacketConn{}, &C.Metadata{}))
	none.release()
}
