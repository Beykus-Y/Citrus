package tunnel

import (
	"cmp"
	"container/list"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// DefaultTUNUDPSessionLimit is how many UDP sessions TUN keeps open at once.
//
// TUN sees every local socket that sends through it as a session of its own,
// and each session holds its own outbound: a local UDP port for DIRECT and the
// plain UDP proxies, a TCP connection for the UDP-over-TCP ones. The session
// lives for udpTimeout after its last datagram, long after the application
// closed its socket, so an application that sends from many short-lived
// sockets makes the core hold a port for each of them for a minute, next to
// the ports of the application's own sockets. Windows gives all programs
// 16384 ephemeral ports by default (49152-65535); a burst like that can use
// them up, and then no program can open a socket (Tcpip events 4266 for UDP
// and 4231 for TCP). The limit is a quarter of that range.
//
// The limit bounds the outbounds that exist, not only the sessions in use. A
// session takes a slot before it dials and gives it back when its dial has
// returned, its outbound's Close has returned and its goroutines have ended.
//
// When every slot is taken, the least recently active sessions are closed, as
// the UDP NAT of upstream sing-tun does with its sessions: a session that keeps
// exchanging datagrams stays, and a closed one is opened again by its next
// datagram, from another local port. The new session waits for a slot in its
// own goroutine, never on the packet path, and gives up after
// C.DefaultUDPTimeout. If closed sessions do not give their slots back (a Close
// that hangs), others are closed in their place, but only until a quarter of
// the slots is stuck; from then on the open sessions are left alone and the new
// ones are refused until a slot is free.
//
// A session counts as one, whatever its outbound holds. That is one socket or
// connection, with one exception: a desync outbound with udp.stable-binding
// shares sockets between voice sessions and keeps them for a while after those
// ended. Those, at most desyncBindingMaxGroups per proxy, come on top of the limit.
const DefaultTUNUDPSessionLimit = 4096

const (
	// udpSessionLogInterval spaces the log lines about closed sessions: during a
	// burst the limit closes sessions again and again.
	udpSessionLogInterval = 30 * time.Second

	// udpSessionCloseGrace is how long a closing session is expected to give its
	// slot back. After that another one is closed for the session that waits.
	udpSessionCloseGrace = 250 * time.Millisecond
)

var (
	errUDPSessionClosed = errors.New("UDP session closed by the TUN session limit")
	errUDPSessionNoSlot = errors.New("no free UDP session within the TUN session limit")
)

// udpSessionClock is the start of the monotonic clock of session activity.
var udpSessionClock = time.Now()

// tunUDPSessions bounds the UDP sessions of TUN.
var tunUDPSessions = newUDPSessionLimiter(DefaultTUNUDPSessionLimit)

// ValidateTUNUDPSessionLimit checks a tun udp-session-limit.
func ValidateTUNUDPSessionLimit(limit int) error {
	if limit < 0 {
		return fmt.Errorf("must be 0 (the default, %d) or more, got %d", DefaultTUNUDPSessionLimit, limit)
	}
	return nil
}

// SetTUNUDPSessionLimit changes how many UDP sessions all TUN inbounds together
// keep open; 0 is DefaultTUNUDPSessionLimit, so that a config without the key
// is limited. The sessions above a lower limit are closed, the others are left
// alone.
func SetTUNUDPSessionLimit(limit int) error {
	if err := ValidateTUNUDPSessionLimit(limit); err != nil {
		return err
	}
	if limit == 0 {
		limit = DefaultTUNUDPSessionLimit
	}
	tunUDPSessions.setLimit(limit)
	return nil
}

// TUNUDPSessionLimit returns the limit in force.
func TUNUDPSessionLimit() int {
	tunUDPSessions.mu.Lock()
	defer tunUDPSessions.mu.Unlock()
	return tunUDPSessions.limit
}

// udpSession is the limiter's handle on one UDP session.
type udpSession struct {
	limiter *udpSessionLimiter
	// Hold the SDK generation until the entire slot is released, including
	// an eviction Close that outlives both packet workers (nil for the CLI).
	embedded *embeddedFlowRun
	key      string // of the NAT table
	sender   C.PacketSender

	// ctx ends when the limit closes the session before its outbound is there: a
	// pending sniff, lookup or dial is given up then. attach ends it and sets
	// both to nil: nothing needs them any more, and with what hangs on it a
	// context is a good part of what an open session weighs.
	ctx    context.Context
	cancel context.CancelFunc

	// active is when a datagram of the session last passed, either way, in
	// nanoseconds since udpSessionClock.
	active atomic.Int64

	// ready is nil when the session got a slot at once; otherwise it is closed
	// when it gets one.
	ready chan struct{}

	// guarded by limiter.mu
	waiting *list.Element // in limiter.waiting, nil when not waiting
	index   int           // in limiter.held, -1 without a slot
	holds   int           // what still uses the slot: goroutines and a pending Close
	closing time.Time     // when the session began to end, zero until then

	mu      sync.Mutex
	pc      C.PacketConn // the outbound, nil until it is dialed
	process string       // the process of the session, when the rules found it
	closed  bool         // closed by the limit
}

// newUDPSession returns the handle of a new session, or nil when the session
// is not limited: only TUN sessions are. Every method works on nil.
func newUDPSession(metadata *C.Metadata, embedded *embeddedFlowRun) *udpSession {
	if metadata.Type != C.TUN {
		return nil
	}
	return tunUDPSessions.newSession(embedded)
}

// context returns the context the session is set up with, for use before attach.
func (s *udpSession) context() context.Context {
	if s == nil {
		return context.Background()
	}
	return s.ctx
}

// touch records a datagram of the session.
func (s *udpSession) touch() {
	if s != nil {
		s.active.Store(int64(time.Since(udpSessionClock)))
	}
}

// wrap notes the sender the NAT table keeps for the session and returns it.
func (s *udpSession) wrap(sender C.PacketSender) C.PacketSender {
	if s != nil {
		s.sender = sender
	}
	return sender
}

// countSends returns the outbound the session's datagrams are sent to: one that
// was sent counts as activity, one that was dropped or failed does not.
func (s *udpSession) countSends(pc C.PacketConn) C.PacketConn {
	if s == nil {
		return pc
	}
	return &udpSessionPacketConn{PacketConn: pc, session: s}
}

// open asks for a slot for the session that has key in the NAT table. It does not block. It reports false when the session is refused; when
// it reports true, the caller must call wait.
func (s *udpSession) open(key string) bool {
	if s == nil {
		return true
	}
	s.key = key
	if !s.limiter.admit(s) {
		s.embedded.childDone()
		return false
	}
	return true
}

// wait blocks until the session has its slot. After an error there is nothing
// to release; otherwise release must follow.
func (s *udpSession) wait() error {
	if s == nil || s.ready == nil {
		return nil
	}
	timeout := time.NewTimer(C.DefaultUDPTimeout)
	defer timeout.Stop()
	retry := time.NewTicker(udpSessionCloseGrace)
	defer retry.Stop()
	for {
		select {
		case <-s.ready:
			return nil
		case <-s.ctx.Done():
			if s.limiter.abandon(s) {
				return s.ctx.Err()
			}
			return nil // it got its slot just now; dial sees cancellation
		case <-retry.C:
			s.limiter.retryEvict(s)
		case <-timeout.C:
			if s.limiter.abandon(s) {
				return errUDPSessionNoSlot
			}
			return nil // it got its slot just now
		}
	}
}

// attach hands the session its dialed outbound, for a reader that calls retire
// and release when it ends. It reports false when the limit closed the session
// while it was dialed; the caller closes pc then.
func (s *udpSession) attach(pc C.PacketConn, metadata *C.Metadata) bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.pc = pc
	s.process = metadata.Process
	s.cancel()
	s.ctx, s.cancel = nil, nil
	s.touch()
	s.limiter.hold(s)
	return true
}

// retire marks a session that ends by itself, so that the limit does not
// choose it any more. It keeps its slot until it is released.
func (s *udpSession) retire() {
	if s != nil {
		s.limiter.retire(s)
	}
}

// release ends one use of the slot, the last one gives it back.
func (s *udpSession) release() {
	if s != nil {
		s.limiter.release(s)
	}
}

// close ends a session the limit chose, and releases it once the outbound's
// Close returned.
func (s *udpSession) close() {
	defer s.release()
	// The NAT table lets go of it first: the next datagram opens a new session
	// however long this one takes to close.
	natTable.DeleteSender(s.key, s.sender, nil)
	s.sender.Close()
	s.mu.Lock()
	s.closed = true
	pc, cancel := s.pc, s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if pc != nil {
		_ = pc.Close()
	}
}

func (s *udpSession) processName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.process
}

// udpSessionPacketConn is the outbound a limited session sends to.
type udpSessionPacketConn struct {
	C.PacketConn
	session *udpSession
}

func (c *udpSessionPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(b, addr)
	if err == nil {
		c.session.touch()
	}
	return n, err
}

type udpSessionLimiter struct {
	mu    sync.Mutex
	limit int
	// held are the sessions with a slot: dialing, open and closing. It is never
	// longer than limit, except after the limit was lowered, until the sessions
	// above the new one are closed.
	held []*udpSession
	// waiting are the *udpSession without a slot yet, first come first served.
	waiting list.List
	// evicting reports whether evict runs.
	evicting bool

	// closed and refused count the sessions since the last log line.
	closed  int
	refused int
	lastLog time.Time
}

func newUDPSessionLimiter(limit int) *udpSessionLimiter {
	return &udpSessionLimiter{limit: limit}
}

func (l *udpSessionLimiter) newSession(embedded *embeddedFlowRun) *udpSession {
	s := &udpSession{limiter: l, index: -1, embedded: embedded}
	embedded.child()
	s.ctx, s.cancel = context.WithCancel(embedded.context())
	s.touch()
	return s
}

// maxWaiting is how many sessions may wait for a slot. A waiting one holds no
// outbound, only its queue of datagrams.
func (l *udpSessionLimiter) maxWaiting() int { return max(64, l.limit/4) }

// maxClosing is how many slots may be closing before no more sessions are
// closed to make room.
func (l *udpSessionLimiter) maxClosing() int { return max(2, l.limit/4) }

// reserve is how many slots are freed at once, so that a burst does not look
// for the least active session for every new one.
func (l *udpSessionLimiter) reserve() int { return l.limit / 16 }

// admit gives s a slot or queues it for one, and reports false when neither is
// possible.
func (l *udpSessionLimiter) admit(s *udpSession) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.waiting.Len() == 0 && len(l.held) < l.limit {
		l.takeLocked(s)
		return true
	}
	if l.waiting.Len() >= l.maxWaiting() {
		l.refused++
		s.cancel()
		return false
	}
	s.ready = make(chan struct{})
	s.waiting = l.waiting.PushBack(s)
	l.evictMoreLocked()
	return true
}

func (l *udpSessionLimiter) takeLocked(s *udpSession) {
	s.index = len(l.held)
	s.holds = 1
	l.held = append(l.held, s)
}

// grantLocked gives the free slots to the sessions that wait.
func (l *udpSessionLimiter) grantLocked() {
	for len(l.held) < l.limit {
		first := l.waiting.Front()
		if first == nil {
			return
		}
		s := l.waiting.Remove(first).(*udpSession)
		s.waiting = nil
		s.touch() // the wait does not make it the next one to close
		l.takeLocked(s)
		close(s.ready)
	}
}

// abandon stops waiting for a slot. It reports false when s got one meanwhile.
func (l *udpSessionLimiter) abandon(s *udpSession) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s.waiting == nil {
		return false
	}
	l.waiting.Remove(s.waiting)
	s.waiting = nil
	l.refused++
	s.cancel()
	s.embedded.childDone()
	return true
}

func (l *udpSessionLimiter) hold(s *udpSession) {
	l.mu.Lock()
	s.holds++
	l.mu.Unlock()
}

func (l *udpSessionLimiter) retire(s *udpSession) {
	l.mu.Lock()
	if s.closing.IsZero() {
		s.closing = time.Now()
	}
	l.mu.Unlock()
}

func (l *udpSessionLimiter) release(s *udpSession) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s.holds--
	if s.holds > 0 {
		return
	}
	last := len(l.held) - 1
	l.held[s.index] = l.held[last]
	l.held[s.index].index = s.index
	l.held[last] = nil
	l.held = l.held[:last]
	s.index = -1
	if s.cancel != nil { // nobody else uses s any more, so without s.mu
		s.cancel()
	}
	l.grantLocked()
	s.embedded.childDone()
}

// setLimit changes the limit and returns the previous one. Sessions above a
// lower limit are closed, the least recently active first.
func (l *udpSessionLimiter) setLimit(limit int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	previous := l.limit
	l.limit = limit
	l.grantLocked()
	l.evictMoreLocked()
	return previous
}

// retryEvict closes further sessions when s still waits after the closed ones
// should have made room. The first in line does it for all.
func (l *udpSessionLimiter) retryEvict(s *udpSession) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s.waiting != nil && s.waiting == l.waiting.Front() {
		l.evictMoreLocked()
	}
}

// evictMoreLocked starts evict when a session waits for a slot or the limit is
// exceeded.
func (l *udpSessionLimiter) evictMoreLocked() {
	if !l.evicting && (l.waiting.Len() > 0 || len(l.held) > l.limit) {
		l.evicting = true
		go l.evict()
	}
}

// excessLocked returns how many of the open sessions to close now.
func (l *udpSessionLimiter) excessLocked(now time.Time) int {
	open, closing, soon := 0, 0, 0
	for _, s := range l.held {
		if s.closing.IsZero() {
			open++
			continue
		}
		closing++
		if now.Sub(s.closing) < udpSessionCloseGrace {
			soon++
		}
	}
	// the slots the waiting sessions lack, without those about to be free
	n := len(l.held) + l.waiting.Len() - l.limit - soon
	if n > 0 {
		n = max(n, l.reserve())
	}
	n = min(n, l.maxClosing()-closing)
	return min(max(n, open-l.limit), open)
}

// evict closes the least recently active sessions until enough slots are free
// or about to be. One evict runs at a time, and what takes long (the order of
// the sessions, the closing, the log) is done without the lock.
func (l *udpSessionLimiter) evict() {
	type candidate struct {
		session *udpSession
		active  int64
	}
	var candidates []candidate
	for {
		l.mu.Lock()
		if l.excessLocked(time.Now()) <= 0 {
			l.evicting = false
			report := l.reportLocked()
			l.mu.Unlock()
			if report != nil {
				report()
			}
			return
		}
		candidates = slices.Grow(candidates[:0], len(l.held))
		for _, s := range l.held {
			if s.closing.IsZero() {
				candidates = append(candidates, candidate{session: s, active: s.active.Load()})
			}
		}
		l.mu.Unlock()

		slices.SortFunc(candidates, func(a, b candidate) int { return cmp.Compare(a.active, b.active) })

		var victims []*udpSession
		l.mu.Lock()
		now := time.Now()
		n := l.excessLocked(now)
		// The second round takes those that were active since the list was made
		// as well, should the others not be enough.
		for _, idleOnly := range []bool{true, false} {
			for _, c := range candidates {
				if len(victims) >= n {
					break
				}
				s := c.session
				if s.index < 0 || !s.closing.IsZero() || idleOnly && s.active.Load() != c.active {
					continue
				}
				s.closing = now
				s.holds++
				victims = append(victims, s)
			}
		}
		l.closed += len(victims)
		l.mu.Unlock()
		for _, s := range victims {
			go s.close() // each on its own: one that hangs does not hold up the others
		}
	}
}

// reportLocked returns a function that logs the closed and refused sessions, or
// nil when there is nothing to log: it does so once per udpSessionLogInterval,
// with the process that has the most open sessions when the rules found the
// processes.
func (l *udpSessionLimiter) reportLocked() func() {
	if l.closed == 0 && l.refused == 0 {
		return nil
	}
	now := time.Now()
	if !l.lastLog.IsZero() && now.Sub(l.lastLog) < udpSessionLogInterval {
		return nil
	}
	limit, closed, refused, sessions := l.limit, l.closed, l.refused, slices.Clone(l.held)
	l.closed, l.refused, l.lastLog = 0, 0, now
	return func() {
		busiest := ""
		counts := make(map[string]int)
		for _, s := range sessions {
			if name := s.processName(); name != "" {
				counts[name]++
				if counts[name] > counts[busiest] {
					busiest = name
				}
			}
		}
		var more string
		if refused > 0 {
			more = fmt.Sprintf(", %d new ones found no free slot", refused)
		}
		if busiest != "" {
			more += fmt.Sprintf("; %d of the open ones are from %s", counts[busiest], busiest)
		}
		log.Warnln("[UDP] TUN reached its limit of %d UDP sessions and closed %d of the least recently active%s", limit, closed, more)
	}
}

// count returns how many sessions have a slot.
func (l *udpSessionLimiter) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.held)
}
