package statistic

import (
	"errors"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"

	"github.com/gofrs/uuid/v5"
)

// Bounds of the history of failed connections (`failed-connections`).
const (
	DefaultFailedSize   = 200
	MaxFailedSize       = 1000
	DefaultFailedMaxAge = 10 * time.Minute
	MaxFailedMaxAge     = 24 * time.Hour

	maxFailedError = 300 // bytes of an error text
)

// FailedConnection is a connection or UDP session whose outbound could not be
// dialed, so that it never was in GET /connections. The fields are named as in
// TrackerInfo. Metadata holds the destination and the inbound only: no source
// address, user or process.
type FailedConnection struct {
	UUID          uuid.UUID   `json:"id"`
	Metadata      *C.Metadata `json:"metadata"`
	Start         time.Time   `json:"start"`
	Chain         C.Chain     `json:"chains"`
	ProviderChain C.Chain     `json:"providerChains"`
	Rule          string      `json:"rule"`
	RulePayload   string      `json:"rulePayload"`
	Error         string      `json:"error"`
	DurationMs    int64       `json:"durationMs"`
}

// FailedSnapshot is the answer of GET /connections/failed.
type FailedSnapshot struct {
	// FailedTotal counts the failures since the history was turned on,
	// those no longer kept included.
	FailedTotal int64 `json:"failedTotal"`
	// Connections are the ones kept, oldest first.
	Connections []*FailedConnection `json:"connections"`
}

// FailedHistory keeps the last failed connections in memory: at most size of
// them, none longer than maxAge.
type FailedHistory struct {
	maxAge time.Duration

	mu    sync.Mutex
	ring  []failedEntry
	head  int // the oldest
	count int
	total int64
	timer *time.Timer // drops the oldest when its time is over; nil when empty
}

type failedEntry struct {
	added time.Time
	fc    *FailedConnection
}

var failedHistory atomic.Pointer[FailedHistory]

// Failed returns the history of failed connections, nil when it is off (the
// default).
func Failed() *FailedHistory { return failedHistory.Load() }

// SetFailedHistory turns the history on, or off with size 0. The entries are
// dropped when it is turned off or its bounds change.
func SetFailedHistory(size int, maxAge time.Duration) {
	old := failedHistory.Load()
	if old != nil && len(old.ring) == size && old.maxAge == maxAge {
		return
	}
	if size <= 0 {
		failedHistory.Store(nil)
	} else {
		failedHistory.Store(&FailedHistory{maxAge: maxAge, ring: make([]failedEntry, size)})
	}
	if old != nil {
		old.Clear()
	}
}

// Add records that dialing proxy for metadata failed with err. The dial began
// at start.
func (h *FailedHistory) Add(metadata *C.Metadata, rule C.Rule, proxy C.ProxyAdapter, err error, start time.Time) {
	now := time.Now()
	fc := &FailedConnection{
		UUID: utils.NewUUIDV4(),
		// The fields are listed rather than removed, so that a new field of
		// Metadata stays out until someone decides about it.
		Metadata: &C.Metadata{
			NetWork:   metadata.NetWork,
			Type:      metadata.Type,
			DstIP:     metadata.DstIP,
			DstPort:   metadata.DstPort,
			Host:      metadata.Host,
			SniffHost: metadata.SniffHost,
			DNSMode:   metadata.DNSMode,
			InName:    metadata.InName,
		},
		Start:      start,
		Error:      redactError(err),
		DurationMs: now.Sub(start).Milliseconds(),
	}
	if rule != nil {
		fc.Rule = rule.RuleType().String()
		if payloadIsDestination(rule.RuleType()) {
			fc.RulePayload = rule.Payload()
		}
	}
	// As in TrackerInfo, from the proxy that was dialed to the outermost
	// group. A connection that failed in its handshake knows its chain. Else a
	// group is followed to the proxy err names, or to the one it picks now.
	p := proxy
	var connErr *C.ConnError
	if errors.As(err, &connErr) {
		fc.Chain, fc.ProviderChain = connErr.Chains, connErr.ProviderChains
		p = nil
	}
	for p != nil {
		fc.Chain = append(C.Chain{p.Name()}, fc.Chain...)
		fc.ProviderChain = append(C.Chain{p.ProxyInfo().ProviderName}, fc.ProviderChain...)
		if picked := C.PickedBy(err, p.Name()); picked != nil {
			p = picked
			continue
		}
		next := p.Unwrap(metadata, false)
		if next == nil {
			break
		}
		p = next
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if failedHistory.Load() != h {
		return // turned off meanwhile: nothing may be left in it
	}
	h.total++
	i := (h.head + h.count) % len(h.ring)
	h.ring[i] = failedEntry{now, fc}
	if h.count < len(h.ring) {
		h.count++
	} else {
		h.head = (h.head + 1) % len(h.ring)
	}
	if h.timer == nil {
		h.timer = time.AfterFunc(h.maxAge, h.expire)
	}
}

// expire drops the entries whose time is over and waits for the next one.
func (h *FailedHistory) expire() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.timer == nil { // cleared
		return
	}
	h.expireLocked(time.Now())
	if h.count == 0 {
		h.timer = nil
		return
	}
	h.timer.Reset(max(time.Until(h.ring[h.head].added.Add(h.maxAge)), time.Millisecond))
}

func (h *FailedHistory) expireLocked(now time.Time) {
	for h.count > 0 && now.Sub(h.ring[h.head].added) >= h.maxAge {
		h.ring[h.head] = failedEntry{}
		h.head = (h.head + 1) % len(h.ring)
		h.count--
	}
}

// Clear drops the entries; the total stays.
func (h *FailedHistory) Clear() {
	h.mu.Lock()
	defer h.mu.Unlock()
	clear(h.ring)
	h.head, h.count = 0, 0
	if h.timer != nil {
		h.timer.Stop()
		h.timer = nil
	}
}

// Snapshot returns the newest limit entries, all of them with limit 0.
func (h *FailedHistory) Snapshot(limit int) *FailedSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireLocked(time.Now())
	n := h.count
	if limit > 0 && limit < n {
		n = limit
	}
	out := &FailedSnapshot{FailedTotal: h.total, Connections: make([]*FailedConnection, n)}
	for i := range out.Connections {
		out.Connections[i] = h.ring[(h.head+h.count-n+i)%len(h.ring)].fc
	}
	return out
}

// payloadIsDestination tells the rules whose payload is about the destination
// from those that name a client (IN-USER, SRC-IP-CIDR, PROCESS-NAME, a logic
// rule around them).
func payloadIsDestination(t C.RuleType) bool {
	switch t {
	case C.Domain, C.DomainSuffix, C.DomainKeyword, C.DomainRegex, C.DomainWildcard, C.GEOSITE, C.GEOIP,
		C.IPASN, C.IPCIDR, C.IPSuffix, C.DstPort, C.RuleSet, C.Network, C.Protocol:
		return true
	}
	return false
}

var (
	errorURL    = regexp.MustCompile(`(?i)\b((?:https?|wss?)://)(?:[^\s/?#"'@]*@)?([^\s/?#"']*)[/?#][^\s"']*`)
	errorUser   = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/?#"'@]*@`)
	errorSecret = regexp.MustCompile(`(?i)\b(password|passwd|psk|token|secret|uuid|(?:private|public|secret|api)[-_ ]?key|authorization)\b(["']?\s*[:=]\s*)(?:(?:bearer|basic)\s+)?["']?[^\s"',;&]+`)
	errorUUID   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
)

// redactError is the text of err for the history: one short line without the
// credentials an outbound may quote from its configuration.
func redactError(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if len(s) > 16*maxFailedError { // bound the work below
		s = s[:16*maxFailedError]
	}
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "?")), " ")
	s = errorURL.ReplaceAllString(s, "$1$2/***")
	s = errorUser.ReplaceAllString(s, "$1")
	s = errorSecret.ReplaceAllString(s, "$1$2***")
	s = errorUUID.ReplaceAllString(s, "***")
	if len(s) > maxFailedError {
		s = strings.ToValidUTF8(s[:maxFailedError], "") + "..."
	}
	return s
}
