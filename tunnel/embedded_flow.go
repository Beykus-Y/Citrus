package tunnel

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/component/nat"
	C "github.com/metacubex/mihomo/constant"
	icontext "github.com/metacubex/mihomo/context"
)

// The standalone CLI never installs this gate. In-process SDK users can
// stop/restart the engine without exiting the host process; an outbound dial
// from a stopped generation must not become a live connection in the next.
var embeddedFlows atomic.Pointer[embeddedFlowRun]

type embeddedFlowRun struct {
	udp        nat.Table
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	pending    map[net.Conn]int
	dnsSockets map[*embeddedDNSSocket]struct{}
	workers    sync.WaitGroup
}

func BeginEmbeddedFlows() {
	ctx, cancel := context.WithCancel(context.Background())
	r := &embeddedFlowRun{cancel: cancel, pending: make(map[net.Conn]int)}
	r.ctx = context.WithValue(ctx, dnsRunKey{}, r)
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
	dnsSockets := make([]*embeddedDNSSocket, 0, len(r.dnsSockets))
	for c := range r.dnsSockets {
		dnsSockets = append(dnsSockets, c)
	}
	clear(r.dnsSockets)
	r.mu.Unlock()
	for _, c := range pending {
		_ = c.Close()
	}
	for _, c := range dnsSockets {
		_ = c.Close()
	}
}

// Admit a worker under the same lock as stop; for TCP also track its
// socket immediately, before it has an outbound tracker.
func (r *embeddedFlowRun) register(c net.Conn) bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return false
	}
	r.workers.Add(1)
	if c != nil {
		r.pending[c]++
	}
	return true
}

func (r *embeddedFlowRun) unregister(c net.Conn) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.pending[c] > 1 {
		r.pending[c]--
	} else {
		delete(r.pending, c)
	}
	r.mu.Unlock()
	r.workers.Done()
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

// WaitEmbeddedFlows joins the canceled generation after its tracked outbound
// sockets have been closed. No new root worker can register after stop().
func WaitEmbeddedFlows() {
	if r := embeddedFlows.Load(); r != nil {
		r.workers.Wait()
	}
}

// A child is retained before starting its goroutine while its parent already
// holds a worker reference. This remains safe if shutdown is waiting.
func (r *embeddedFlowRun) child() {
	if r != nil {
		r.workers.Add(1)
	}
}
func (r *embeddedFlowRun) childDone() {
	if r != nil {
		r.workers.Done()
	}
}

// BindTCPIngress is an internal, optional hook for the three embedded TCP
// client listeners. Capture the generation before parsing any client data.
// An old listener cannot register in the next run: the SDK closes it before
// that run is installed, and we check its closed flag *after* loading the run.
func (t tunnel) BindTCPIngress(c net.Conn, closed func() bool) (C.Tunnel, func()) {
	r := embeddedFlows.Load()
	if r == nil {
		return t, nil // CLI
	}
	if closed() || Status() != Running || !r.register(c) {
		return nil, nil
	}
	return boundTCPIngress{tunnel: t, run: r}, func() { r.unregister(c) }
}

type boundTCPIngress struct {
	tunnel
	run *embeddedFlowRun
}

func (t boundTCPIngress) HandleTCPConn(c net.Conn, m *C.Metadata) {
	handleTCPConnForRun(icontext.NewConnContext(c, m), t.run)
}

func (t tunnel) EmbeddedFlowActive() bool { return embeddedFlows.Load() != nil }

// BindUDPIngress captures a receive generation before a blocking socket read.
// It does not retain a worker across the read: a listener with no datagrams
// must not delay shutdown. A read spanning the boundary can be dropped, but
// it may never admit a datagram from an old run into a new one.
func (t tunnel) BindUDPIngress() C.Tunnel {
	r := embeddedFlows.Load()
	if r == nil {
		return t // CLI
	}
	return boundUDPIngress{tunnel: t, run: r}
}

type boundUDPIngress struct {
	tunnel
	run *embeddedFlowRun
}

func (t boundUDPIngress) HandleUDPPacket(p C.UDPPacket, m *C.Metadata) {
	handleUDPPacketForRun(p, m, t.run)
}

// BindEmbeddedWork retains work that accesses the core's routing/DNS
// configuration before or outside the normal TCP/UDP outbound (TUN callbacks,
// including DNS and ICMP). TCP sockets are canceled along with other ingress.
func (t tunnel) BindEmbeddedWork(ctx context.Context, c net.Conn, closed func() bool) (context.Context, func(), bool) {
	return bindEmbeddedWork(embeddedFlows.Load(), ctx, c, closed)
}

func bindEmbeddedWork(r *embeddedFlowRun, ctx context.Context, c net.Conn, closed func() bool) (context.Context, func(), bool) {
	if r == nil {
		return ctx, nil, true // CLI
	}
	if closed() || ctx.Err() != nil || Status() != Running || !r.register(c) {
		return ctx, nil, false
	}
	ctx, cancel := context.WithCancel(context.WithValue(ctx, dnsRunKey{}, r))
	stop := context.AfterFunc(r.context(), cancel)
	return ctx, func() {
		stop()
		cancel()
		r.unregister(c)
	}, true
}
