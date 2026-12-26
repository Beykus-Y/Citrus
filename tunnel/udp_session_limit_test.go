package tunnel

import (
	"context"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// closeCountingPacketConn is an outbound of which the limiter only closes. Its
// Close waits for block, when there is one.
type closeCountingPacketConn struct {
	C.PacketConn
	session *udpSession
	block   chan struct{}
	closed  atomic.Int32
}

func (c *closeCountingPacketConn) Close() error {
	if c.closed.Add(1) == 1 {
		// what the reader does when the outbound is closed under it
		c.session.retire()
		defer c.session.release()
	}
	if c.block != nil {
		<-c.block
	}
	return nil
}

func openSession(l *udpSessionLimiter) (*udpSession, bool) {
	s := l.newSession(nil)
	s.wrap(newPacketSender())
	return s, s.open("")
}

// limitedSession returns a session of l, dialed, whose last datagram passed at
// active.
func limitedSession(t *testing.T, l *udpSessionLimiter, active int64) (*udpSession, *closeCountingPacketConn) {
	t.Helper()
	return limitedSessionBlocking(t, l, active, nil)
}

func limitedSessionBlocking(t *testing.T, l *udpSessionLimiter, active int64, block chan struct{}) (*udpSession, *closeCountingPacketConn) {
	t.Helper()
	s, ok := openSession(l)
	require.True(t, ok)
	require.NoError(t, s.wait())
	pc := &closeCountingPacketConn{session: s, block: block}
	require.True(t, s.attach(pc, &C.Metadata{}))
	s.release() // the dialing goroutine; the reader keeps the slot
	s.active.Store(active)
	return s, pc
}

// checkLimiter verifies the bookkeeping of l.
func checkLimiter(t *testing.T, l *udpSessionLimiter) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, s := range l.held {
		require.Equal(t, i, s.index)
		require.Positive(t, s.holds)
		require.Nil(t, s.waiting)
	}
	require.LessOrEqual(t, l.waiting.Len(), l.maxWaiting())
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
	// a sixteenth of the limit is freed at once: two sessions close for the
	// one that needs a slot, and the next one finds the other slot free
	require.Eventually(t, func() bool { return l.count() == 31 }, time.Second, 5*time.Millisecond)
	assert.EqualValues(t, 1, conns[0].closed.Load())
	assert.EqualValues(t, 1, conns[1].closed.Load())
	limitedSession(t, l, 33)
	assert.Equal(t, 32, l.count())
	for _, pc := range conns[2:] {
		assert.Zero(t, pc.closed.Load())
	}
}

func TestUDPSessionClosedWhileDialed(t *testing.T) {
	l := newUDPSessionLimiter(1)
	s, ok := openSession(l)
	require.True(t, ok)
	require.NoError(t, s.wait())
	next, ok := openSession(l) // closes s before its outbound was dialed
	require.True(t, ok)
	select {
	case <-s.context().Done():
	case <-time.After(time.Second):
		t.Fatal("the dial was not canceled")
	}
	pc := &closeCountingPacketConn{session: s}
	assert.False(t, s.attach(pc, &C.Metadata{}), "the dialed outbound is refused")
	select {
	case <-next.ready:
		t.Fatal("the slot was given away while the dial still used it")
	case <-time.After(50 * time.Millisecond):
	}
	s.release()
	require.NoError(t, next.wait())
	assert.Equal(t, 1, l.count())
	next.release()
	assert.Zero(t, l.count())
}

// An open session keeps nothing of the context it was dialed with, whichever
// way it ends.
func TestUDPSessionDropsItsContext(t *testing.T) {
	for _, byLimit := range []bool{true, false} {
		l := newUDPSessionLimiter(1)
		s, ok := openSession(l)
		require.True(t, ok)
		ctx := s.context()
		require.NoError(t, ctx.Err())
		pc := &closeCountingPacketConn{session: s}
		require.True(t, s.attach(pc, &C.Metadata{}))
		require.Error(t, ctx.Err())
		require.Nil(t, s.ctx)
		require.Nil(t, s.cancel)
		s.release() // the dial
		require.Equal(t, 1, l.count())
		if byLimit {
			_, ok = openSession(l)
			require.True(t, ok)
			require.Eventually(t, func() bool { return pc.closed.Load() == 1 }, 5*time.Second, time.Millisecond)
		} else {
			_ = pc.Close()
			require.Zero(t, l.count())
		}
	}
}

func TestUDPSessionReleased(t *testing.T) {
	l := newUDPSessionLimiter(4)
	s, pc := limitedSession(t, l, 1)
	s.retire()
	s.release()
	assert.Zero(t, l.count())
	assert.Zero(t, pc.closed.Load(), "an ended session is not closed again")
}

func TestUDPSessionOnlyForTUN(t *testing.T) {
	for _, typ := range []C.Type{C.SOCKS5, C.TUNNEL, C.TPROXY, C.VLESS, C.HYSTERIA2} {
		assert.Nil(t, newUDPSession(&C.Metadata{Type: typ}, nil), typ.String())
	}
	s := newUDPSession(&C.Metadata{Type: C.TUN}, nil)
	require.NotNil(t, s)
	assert.Same(t, tunUDPSessions, s.limiter)

	// a session that is not limited works through a nil handle
	var none *udpSession
	sender := newPacketSender()
	pc := &closeCountingPacketConn{}
	assert.Same(t, sender, none.wrap(sender))
	assert.Same(t, pc, none.countSends(pc))
	none.touch()
	assert.True(t, none.open(""))
	assert.NoError(t, none.wait())
	assert.NoError(t, none.context().Err())
	assert.True(t, none.attach(pc, &C.Metadata{}))
	none.retire()
	none.release()
}

// A Close that hangs keeps its slot, so the bound holds, and does not keep the
// others from being closed.
func TestUDPSessionHungCloseHoldsOnlyItsSlot(t *testing.T) {
	const limit = 8
	l := newUDPSessionLimiter(limit)
	block := make(chan struct{})
	_, hung := limitedSessionBlocking(t, l, 0, block)
	for i := range limit - 1 {
		limitedSession(t, l, int64(i)+1)
	}
	for range 20 {
		s, _ := limitedSession(t, l, 0) // waits past the hung one the first time
		s.touch()
		require.LessOrEqual(t, l.count(), limit)
	}
	assert.EqualValues(t, 1, hung.closed.Load())
	checkLimiter(t, l)
	close(block)
	require.Eventually(t, func() bool { return l.count() < limit }, time.Second, time.Millisecond)
}

// When every Close hangs the limit does not sacrifice all sessions to it: a
// quarter of the slots is the most, the others stay, and new sessions are
// refused, first after a wait and then, with the queue full, at once.
func TestUDPSessionAllClosesHang(t *testing.T) {
	const limit = 16
	l := newUDPSessionLimiter(limit)
	block := make(chan struct{})
	conns := make([]*closeCountingPacketConn, limit)
	for i := range conns {
		_, conns[i] = limitedSessionBlocking(t, l, int64(i), block)
	}
	var waiting []*udpSession
	for range l.maxWaiting() {
		s, ok := openSession(l)
		require.True(t, ok)
		waiting = append(waiting, s)
	}
	refused, ok := openSession(l)
	assert.False(t, ok, "the queue is full")
	assert.Error(t, refused.context().Err())

	errs := make(chan error, len(waiting))
	for _, s := range waiting {
		go func() { errs <- s.wait() }()
	}
	for range waiting {
		assert.ErrorIs(t, <-errs, errUDPSessionNoSlot)
	}
	assert.Equal(t, limit, l.count())
	for i, pc := range conns {
		want := int32(0)
		if i < l.maxClosing() {
			want = 1
		}
		assert.Equal(t, want, pc.closed.Load(), "session %d", i)
	}
	checkLimiter(t, l)

	// it recovers once the closes return
	close(block)
	require.Eventually(t, func() bool { return l.count() == limit-l.maxClosing() }, time.Second, time.Millisecond)
	s, ok := openSession(l)
	require.True(t, ok)
	require.NoError(t, s.wait())
}

func TestUDPSessionLimitChanged(t *testing.T) {
	l := newUDPSessionLimiter(20)
	conns := make([]*closeCountingPacketConn, 20)
	for i := range conns {
		_, conns[i] = limitedSession(t, l, int64(i))
	}
	assert.Equal(t, 20, l.setLimit(5))
	require.Eventually(t, func() bool { return l.count() == 5 }, time.Second, time.Millisecond, "a lower limit closes the sessions above it")
	for i, pc := range conns {
		want := int32(1)
		if i >= 15 {
			want = 0
		}
		assert.Equal(t, want, pc.closed.Load(), "session %d", i)
	}

	// a higher limit lets the waiting sessions in
	block := make(chan struct{})
	defer close(block)
	l = newUDPSessionLimiter(1)
	limitedSessionBlocking(t, l, 0, block)
	s, ok := openSession(l)
	require.True(t, ok)
	l.setLimit(2)
	require.NoError(t, s.wait())
	assert.Equal(t, 2, l.count())
	checkLimiter(t, l)
}

// Sessions open, exchange datagrams, end by themselves and are closed by the
// limit at the same time as it changes: the bound holds for the outbounds, and
// every slot comes back.
func TestUDPSessionLimiterConcurrent(t *testing.T) {
	const limit = 32
	l := newUDPSessionLimiter(limit)
	var open, peak atomic.Int64
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	var wg sync.WaitGroup
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				s, ok := openSession(l)
				if !ok {
					time.Sleep(time.Millisecond)
					continue
				}
				if s.wait() != nil {
					continue
				}
				n := open.Add(1)
				for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
				}
				pc := &timedPacketConn{done: make(chan struct{})}
				attached := s.attach(pc, &C.Metadata{})
				if attached {
					conn := s.countSends(pc)
					for range rand.IntN(10) {
						_, _ = conn.WriteTo(nil, nil)
						select {
						case <-pc.done:
						case <-time.After(time.Duration(rand.IntN(300)) * time.Microsecond):
						}
					}
					s.retire()
				}
				_ = pc.Close()
				open.Add(-1)
				if attached {
					s.release()
				}
				s.release()
			}
		}()
	}
	for ctx.Err() == nil {
		l.setLimit(limit - rand.IntN(limit/2))
		time.Sleep(5 * time.Millisecond)
	}
	wg.Wait()
	require.Eventually(t, func() bool { return l.count() == 0 }, 5*time.Second, time.Millisecond)
	assert.LessOrEqual(t, peak.Load(), int64(limit))
	assert.Zero(t, l.waiting.Len())
}

type timedPacketConn struct {
	C.PacketConn
	once sync.Once
	done chan struct{}
}

func (c *timedPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }

func (c *timedPacketConn) Close() error {
	c.once.Do(func() {
		time.Sleep(time.Duration(rand.IntN(500)) * time.Microsecond)
		close(c.done)
	})
	return nil
}
