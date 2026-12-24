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
	if !old.register(left) {
		t.Fatal("could not register pending ingress")
	}
	EndEmbeddedFlows()
	old.unregister(left)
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
	// Finish the same Stop/Begin sequence used by restart and ResetNetwork
	// while the ingress goroutine still owns the old packet.
	EndEmbeddedFlows()
	BeginEmbeddedFlows()
	fresh := embeddedFlows.Load()
	key := "127.0.0.1:31212"
	fresh.udpTable().GetOrCreate(key, func() C.PacketSender { return reportingSender{result: p.result} })
	// Exercise the actual reader defer (sender close, socket close, NAT delete)
	// after the new session has installed exactly the same NAT key.
	old.udpTable().GetOrCreate(key, func() C.PacketSender { return newPacketSender() })
	pc := &finishedUDPReader{}
	handleUDPToLocal(old.udpTable(), nil, pc, newPacketSender(), key, netip.AddrPort{}, nil)
	if !pc.closed {
		t.Fatal("UDP reader did not release its socket")
	}
	if _, found := old.udpTable().GetOrCreate(key, func() C.PacketSender { return nil }); found {
		t.Fatal("deferred cleanup did not remove the old mapping")
	}
	close(p.resume)
	select {
	case got := <-p.result:
		if got != "dropped" {
			t.Fatalf("stale packet %s", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stale packet was not released")
	}
	if _, found := fresh.udpTable().GetOrCreate(key, func() C.PacketSender { return nil }); !found {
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
		if proxy, _, err := resolveMetadata(&C.Metadata{Type: C.INNER, NetWork: C.UDP, DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: 53}); err == nil || proxy != nil {
			t.Fatalf("%v: proxy %v, error %v", m, proxy, err)
		}
	}
}
