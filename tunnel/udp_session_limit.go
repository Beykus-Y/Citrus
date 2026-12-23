package tunnel

import (
	"errors"
	"fmt"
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
// Past the limit the least recently active sessions are closed first, as the
// UDP NAT of upstream sing-tun does with its sessions: a session that keeps
// exchanging datagrams stays, and a closed one is opened again by its next
// datagram, from another local port.
const DefaultTUNUDPSessionLimit = 4096

// udpSessionLogInterval spaces the log lines about closed sessions: during a
// burst the limit closes sessions again and again.
const udpSessionLogInterval = 30 * time.Second

var errUDPSessionClosed = errors.New("UDP session closed by the TUN session limit")

// udpSessionClock is the start of the monotonic clock of session activity.
var udpSessionClock = time.Now()

// tunUDPSessions bounds the UDP sessions of TUN.
var tunUDPSessions = newUDPSessionLimiter(DefaultTUNUDPSessionLimit)

// udpSession is the limiter's handle on one UDP session.
type udpSession struct {
	limiter *udpSessionLimiter
	// active is when a datagram of the session last passed, either way, in
	// nanoseconds since udpSessionClock.
	active atomic.Int64

	mu      sync.Mutex
	pc      C.PacketConn // the outbound, nil until it is dialed
	process string       // the process of the session, when the rules found it
	closed  bool         // closed by the limit
}

// newUDPSession returns the handle of a new session, or nil when the session
// is not limited: only TUN sessions are. Every method works on nil.
func newUDPSession(metadata *C.Metadata) *udpSession {
	if metadata.Type != C.TUN {
		return nil
	}
	s := &udpSession{limiter: tunUDPSessions}
	s.touch()
	return s
}

// touch records a datagram of the session.
func (s *udpSession) touch() {
	if s != nil {
		s.active.Store(int64(time.Since(udpSessionClock)))
	}
}

// wrap returns the sender the NAT table keeps for the session: a datagram it
// sends counts as activity.
func (s *udpSession) wrap(sender C.PacketSender) C.PacketSender {
	if s == nil {
		return sender
	}
	return &udpSessionSender{PacketSender: sender, session: s}
}

// open counts the session against the limit, closing the least recently
// active sessions when it is reached.
func (s *udpSession) open() {
	if s != nil {
		s.limiter.add(s)
	}
}

// attach hands the session its dialed outbound. It reports false when the
// limit closed the session while it was dialed; the caller closes pc then.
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
	return true
}

// release takes an ended session off the count.
func (s *udpSession) release() {
	if s != nil {
		s.limiter.remove(s)
	}
}

// close closes the session's outbound. The session then ends as it does after
// udpTimeout: its reader stops and takes it out of the NAT table.
func (s *udpSession) close() {
	s.mu.Lock()
	s.closed = true
	pc := s.pc
	s.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
}

func (s *udpSession) processName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.process
}

// udpSessionSender is the sender of a limited session.
type udpSessionSender struct {
	C.PacketSender
	session *udpSession
}

func (s *udpSessionSender) Send(packet C.PacketAdapter) {
	s.session.touch()
	s.PacketSender.Send(packet)
}

type udpSessionLimiter struct {
	mu       sync.Mutex
	limit    int
	sessions map[*udpSession]struct{}
	// closed counts the sessions closed since the last log line.
	closed  int
	lastLog time.Time
}

func newUDPSessionLimiter(limit int) *udpSessionLimiter {
	return &udpSessionLimiter{limit: limit, sessions: make(map[*udpSession]struct{})}
}

func (l *udpSessionLimiter) add(s *udpSession) {
	l.mu.Lock()
	l.sessions[s] = struct{}{}
	var victims []*udpSession
	if len(l.sessions) > l.limit {
		// Close a sixteenth of the limit at once, so that a burst does not
		// sort the sessions for every new one.
		victims = l.leastActiveLocked(len(l.sessions) - (l.limit - l.limit/16))
		for _, victim := range victims {
			delete(l.sessions, victim)
		}
		l.logLocked(len(victims))
	}
	l.mu.Unlock()
	if len(victims) > 0 {
		go func() {
			for _, victim := range victims {
				victim.close()
			}
		}()
	}
}

func (l *udpSessionLimiter) remove(s *udpSession) {
	l.mu.Lock()
	delete(l.sessions, s)
	l.mu.Unlock()
}

// leastActiveLocked returns the n sessions whose last datagram is the oldest.
func (l *udpSessionLimiter) leastActiveLocked(n int) []*udpSession {
	type entry struct {
		session *udpSession
		active  int64
	}
	entries := make([]entry, 0, len(l.sessions))
	for s := range l.sessions {
		entries = append(entries, entry{session: s, active: s.active.Load()})
	}
	slices.SortFunc(entries, func(a, b entry) int {
		switch {
		case a.active < b.active:
			return -1
		case a.active > b.active:
			return 1
		}
		return 0
	})
	n = min(n, len(entries))
	victims := make([]*udpSession, n)
	for i := range victims {
		victims[i] = entries[i].session
	}
	return victims
}

// logLocked reports closed sessions, at most once per udpSessionLogInterval,
// with the process that has the most open sessions when the rules found the
// processes.
func (l *udpSessionLimiter) logLocked(closed int) {
	l.closed += closed
	now := time.Now()
	if !l.lastLog.IsZero() && now.Sub(l.lastLog) < udpSessionLogInterval {
		return
	}
	busiest := ""
	counts := make(map[string]int)
	for s := range l.sessions {
		if name := s.processName(); name != "" {
			counts[name]++
			if counts[name] > counts[busiest] {
				busiest = name
			}
		}
	}
	var top string
	if busiest != "" {
		top = fmt.Sprintf("; %d of the open ones are from %s", counts[busiest], busiest)
	}
	log.Warnln("[UDP] TUN reached its limit of %d UDP sessions and closed %d of the least recently active%s", l.limit, l.closed, top)
	l.closed = 0
	l.lastLog = now
}

// setLimit changes the limit for tests; it returns the previous one.
func (l *udpSessionLimiter) setLimit(limit int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	previous := l.limit
	l.limit = limit
	return previous
}

// count returns how many sessions are counted against the limit.
func (l *udpSessionLimiter) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sessions)
}
