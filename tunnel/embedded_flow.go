package tunnel

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
)

// The standalone CLI never installs this gate. In-process SDK users can
// stop/restart the engine without exiting the host process; an outbound dial
// from a stopped generation must not become a live connection in the next.
var embeddedFlows atomic.Pointer[embeddedFlowRun]

type embeddedFlowRun struct {
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	workers   sync.WaitGroup
	drainOnce sync.Once
	drained   chan struct{}
}

// BeginEmbeddedFlows never replaces a scope until every active worker, including
// the NAT reader's deferred deletion, has finished. The native NAT table can
// therefore be reused without late cleanup deleting a newer mapping.
func BeginEmbeddedFlows() error {
	if old := embeddedFlows.Load(); old != nil {
		old.stop()
		if err := WaitEmbeddedFlows(); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &embeddedFlowRun{drained: make(chan struct{}), cancel: cancel}
	r.ctx = context.WithValue(ctx, dnsRunKey{}, r)
	embeddedFlows.Store(r)
	return nil
}

func EndEmbeddedFlows() {
	if r := embeddedFlows.Load(); r != nil {
		r.stop()
	}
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
	r.mu.Unlock()
}

// Acquire joins work to this lifetime; use the core's normal connection I/O
// interrupter for a blocked handshake rather than a second socket registry.
func (r *embeddedFlowRun) acquire(c net.Conn) (finish func(), ok bool) {
	if r == nil {
		return func() {}, true
	}
	if !r.admitTracker(func() { r.workers.Add(1) }) {
		return nil, false
	}
	if c == nil {
		return r.workers.Done, true
	}
	end := N.SetupContextForConn(r.ctx, c)
	return func() { end(nil); r.workers.Done() }, true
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
func WaitEmbeddedFlows() error {
	if r := embeddedFlows.Load(); r != nil {
		r.drainOnce.Do(func() { go func() { r.workers.Wait(); close(r.drained) }() })
		timer := time.NewTimer(750 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-r.drained:
		case <-timer.C:
			return context.DeadlineExceeded
		}
	}
	return nil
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

// TrackTCPIngress owns an accepted socket before its protocol handshake.
func TrackTCPIngress(c net.Conn, closed func() bool) (func(), bool) {
	r := embeddedFlows.Load()
	if closed() || Status() != Running {
		return nil, false
	}
	return r.acquire(c)
}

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
	if closed() || ctx.Err() != nil || Status() != Running {
		return ctx, nil, false
	}
	release, ok := r.acquire(c)
	if !ok {
		return ctx, nil, false
	}
	ctx, cancel := context.WithCancel(context.WithValue(ctx, dnsRunKey{}, r))
	stop := context.AfterFunc(r.context(), cancel)
	return ctx, func() {
		stop()
		cancel()
		release()
	}, true
}
