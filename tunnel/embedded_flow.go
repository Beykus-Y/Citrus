package tunnel

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/component/nat"
)

// The standalone CLI never installs this gate. In-process SDK users can
// stop/restart the engine without exiting the host process; an outbound dial
// from a stopped generation must not become a live connection in the next.
var embeddedFlows atomic.Pointer[embeddedFlowRun]

type embeddedFlowRun struct {
	udp     nat.Table
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	pending map[net.Conn]struct{}
}

func BeginEmbeddedFlows() {
	ctx, cancel := context.WithCancel(context.Background())
	r := &embeddedFlowRun{ctx: ctx, cancel: cancel, pending: make(map[net.Conn]struct{})}
	if old := embeddedFlows.Swap(r); old != nil {
		old.stop()
	}
}

func EndEmbeddedFlows() {
	if r := embeddedFlows.Load(); r != nil {
		r.stop()
	}
}

// Keep an old UDP sender and its deferred cleanup on the old table even if
// a new generation immediately reuses the same client address.
func (r *embeddedFlowRun) udpTable() *nat.Table {
	if r == nil {
		return natTable
	}
	return &r.udp
}

func (r *embeddedFlowRun) context() context.Context {
	if r == nil {
		return context.Background()
	}
	return r.ctx
}

func (r *embeddedFlowRun) stop() {
	r.mu.Lock()
	r.cancel()
	pending := make([]net.Conn, 0, len(r.pending))
	for c := range r.pending {
		pending = append(pending, c)
	}
	clear(r.pending)
	r.mu.Unlock()
	for _, c := range pending {
		_ = c.Close()
	}
}

// Register incoming TCP sockets before sniffing/connecting, not after. This
// lets Stop interrupt a half-open local connection that has no tracker yet.
func (r *embeddedFlowRun) register(c net.Conn) bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return false
	}
	r.pending[c] = struct{}{}
	return true
}

func (r *embeddedFlowRun) unregister(c net.Conn) {
	if r == nil {
		return
	}
	r.mu.Lock()
	delete(r.pending, c)
	r.mu.Unlock()
}

// admitTracker serializes late tracker admission with stop. Stop cancels
// under this lock before the executor closes the tracked connections. Thus
// a late dial is either included in that sweep or rejected.
func (r *embeddedFlowRun) admitTracker(f func()) bool {
	if r == nil {
		f()
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return false
	}
	f()
	return true
}
