package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func TestEmbeddedFlowGateCancelsAndRejectsLateTrackers(t *testing.T) {
	BeginEmbeddedFlows()
	// Restore CLI behavior even on failure; these tests are serialized with
	// other tests (no t.Parallel).
	defer func() { EndEmbeddedFlows(); embeddedFlows.Store(nil) }()
	old := embeddedFlows.Load()
	left, right := net.Pipe()
	defer right.Close()
	finish, ok := old.acquire(left)
	if !ok {
		t.Fatal("could not register pending ingress")
	}
	EndEmbeddedFlows()
	finish()
	if old.context().Err() != context.Canceled {
		t.Fatal("pending dial context not canceled")
	}
	if old.admitTracker(func() { t.Error("late tracker was admitted") }) {
		t.Fatal("stale tracker accepted")
	}
	_ = right.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := right.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("pending ingress was not closed: %v", err)
	}
	BeginEmbeddedFlows()
	active := embeddedFlows.Load()
	if active == old || active.context().Err() != nil {
		t.Fatal("new run was not fresh")
	}
	if old.admitTracker(func() { t.Error("old run became active again") }) {
		t.Fatal("old run accepted a tracker")
	}
	admitted := false
	if !active.admitTracker(func() { admitted = true }) || !admitted {
		t.Fatal("new run rejected tracker")
	}
}

type gatedUDPPacket struct {
	C.UDPPacket
	captured, resume chan struct{}
	result           chan string
}

func (p *gatedUDPPacket) LocalAddr() net.Addr {
	close(p.captured)
	<-p.resume
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 31212}
}
func (p *gatedUDPPacket) Drop() { p.result <- "dropped" }

type reportingSender struct {
	C.PacketSender
	result chan string
}

func (s reportingSender) Send(C.PacketAdapter) { s.result <- "forwarded" }

func TestUDPHandoffDoesNotAdoptNextEmbeddedGeneration(t *testing.T) {
	previous := status.Load()
	defer func() { status.Store(previous); EndEmbeddedFlows(); embeddedFlows.Store(nil) }()
	BeginEmbeddedFlows()
	OnRunning()
	p := &gatedUDPPacket{captured: make(chan struct{}), resume: make(chan struct{}), result: make(chan string, 2)}
	metadata := &C.Metadata{Type: C.SOCKS5, DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: 53}
	old := embeddedFlows.Load()
	go Tunnel.HandleUDPPacket(p, metadata)
	select {
	case <-p.captured:
	case <-time.After(5 * time.Second):
		t.Fatal("never entered UDP handoff")
	}
	// Simulate a reader retained before Stop: the real upstream cleanup must
	// run before Begin can admit traffic with the same NAT key.
	key := "127.0.0.1:31212"
	sender, _ := natTable.GetOrCreate(key, func() C.PacketSender { return newPacketSender() })
	old.child()
	EndEmbeddedFlows()
	if err := BeginEmbeddedFlows(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("new run admitted before NAT cleanup: %v", err)
	}
	pc := &finishedUDPReader{}
	handleUDPToLocal(nil, pc, sender, key, netip.AddrPort{}, nil)
	old.childDone()
	if !pc.closed {
		t.Fatal("UDP reader did not release its socket")
	}
	if err := BeginEmbeddedFlows(); err != nil {
		t.Fatal(err)
	}
	if _, found := natTable.GetOrCreate(key, func() C.PacketSender { return reportingSender{result: p.result} }); found {
		t.Fatal("old NAT mapping survived drain")
	}
	defer natTable.Delete(key)
	close(p.resume)
	select {
	case got := <-p.result:
		if got != "dropped" {
			t.Fatalf("stale packet %s", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stale packet was not released")
	}
	if _, found := natTable.GetOrCreate(key, func() C.PacketSender { return nil }); !found {
		t.Fatal("late old-session cleanup deleted the new session")
	}
}

type finishedUDPReader struct {
	C.PacketConn
	closed bool
}

func (*finishedUDPReader) SetReadDeadline(time.Time) error { return nil }
func (*finishedUDPReader) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	return nil, nil, nil, io.EOF
}
func (p *finishedUDPReader) Close() error { p.closed = true; return nil }

func TestEmbeddedCanceledRetryDoesNotDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := retry(ctx, func(context.Context) (int, error) { t.Fatal("dial invoked after cancellation"); return 0, nil }, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestEmbeddedMissingOutboundReturnsError(t *testing.T) {
	oldP, oldProviders := UpdateProxies(nil, nil)
	defer UpdateProxies(oldP, oldProviders)
	oldR, oldS, oldRP := UpdateRules(nil, nil, nil)
	defer UpdateRules(oldR, oldS, oldRP)
	oldMode := Mode()
	defer SetMode(oldMode)
	for _, m := range []TunnelMode{Direct, Global, Rule} {
		SetMode(m)
		if proxy, _, err := resolveMetadata(context.Background(), &C.Metadata{Type: C.INNER, NetWork: C.UDP, DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: 53}); err == nil || proxy != nil {
			t.Fatalf("%v: proxy %v, error %v", m, proxy, err)
		}
	}
}

// A canceled generation must give up waiting slots immediately, but it may
// not admit a replacement while the evicted generation still owns an outbound.
func TestEmbeddedTUNUDPLimiterDrainsWaitingAndClosingSessions(t *testing.T) {
	if err := BeginEmbeddedFlows(); err != nil {
		t.Fatal(err)
	}
	defer func() { EndEmbeddedFlows(); embeddedFlows.Store(nil) }()
	old := embeddedFlows.Load()
	limiter := newUDPSessionLimiter(1)
	first := limiter.newSession(old)
	first.wrap(newPacketSender())
	if !first.open("embedded-old-session") || first.wait() != nil {
		t.Fatal("first session could not open")
	}
	block := make(chan struct{})
	blockClosed := false
	defer func() {
		if !blockClosed {
			close(block)
		}
	}()
	outbound := &closeCountingPacketConn{session: first, block: block}
	if !first.attach(outbound, &C.Metadata{}) {
		t.Fatal("first session could not attach")
	}
	first.release() // dialing worker exited; reader holds the slot

	waiting := limiter.newSession(old)
	waiting.wrap(newPacketSender())
	if !waiting.open("embedded-waiting-session") {
		t.Fatal("second session could not queue")
	}
	waited := make(chan error, 1)
	go func() { waited <- waiting.wait() }()
	deadline := time.Now().Add(2 * time.Second)
	for outbound.closed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if outbound.closed.Load() == 0 {
		t.Fatal("first session was never evicted")
	}
	EndEmbeddedFlows()
	select {
	case err := <-waited:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiting session did not cancel: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiting session kept the generation alive")
	}
	if err := BeginEmbeddedFlows(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("new run admitted while the old outbound Close blocked: %v", err)
	}
	close(block)
	blockClosed = true
	if err := WaitEmbeddedFlows(); err != nil {
		t.Fatal(err)
	}
	if limiter.count() != 0 {
		t.Fatal("old limiter slot leaked")
	}
	if err := BeginEmbeddedFlows(); err != nil {
		t.Fatal(err)
	}
	fresh := limiter.newSession(embeddedFlows.Load())
	fresh.wrap(newPacketSender())
	if !fresh.open("embedded-old-session") || fresh.wait() != nil || fresh.context().Err() != nil {
		t.Fatal("fresh session cannot reuse the same slot")
	}
	fresh.release()
}

func TestEmbeddedTUNUDPLimiterCancelsPendingDial(t *testing.T) {
	if err := BeginEmbeddedFlows(); err != nil {
		t.Fatal(err)
	}
	defer func() { EndEmbeddedFlows(); embeddedFlows.Store(nil) }()
	old := embeddedFlows.Load()
	limiter := newUDPSessionLimiter(1)
	s := limiter.newSession(old)
	s.wrap(newPacketSender())
	if !s.open("embedded-dial-session") || s.wait() != nil {
		t.Fatal("dial could not take slot")
	}
	ctx := s.context()
	if ctx.Value(dnsRunKey{}) != old {
		t.Fatal("DNS work lost the captured generation")
	}
	EndEmbeddedFlows()
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("in-flight dial not canceled")
	}
	if err := BeginEmbeddedFlows(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("new run admitted before canceled dial released slot: %v", err)
	}
	s.release()
	if err := BeginEmbeddedFlows(); err != nil {
		t.Fatal(err)
	}
}
