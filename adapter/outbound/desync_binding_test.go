package outbound

// Tests of udp.stable-binding (desync_binding.go). The pool tests run on
// loopback with a server that answers the discovery request the way a voice
// server does. The 75-second test of one socket through a handover runs only
// with CITRUS_LONG_TESTS=1.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Nemu-x/desync"
	C "github.com/metacubex/mihomo/constant"
)

func bindingTestServer(t *testing.T) (*net.UDPConn, desyncBindingOwner, func(context.Context) (net.PacketConn, error)) {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			packet := append([]byte(nil), buf[:n]...)
			// Library fake datagrams expire before a real remote server; on
			// loopback this fixture must discard their 64-byte dummy payload.
			if len(packet) == 64 {
				continue
			}
			if _, ok := desyncDiscovery(packet, 1); ok {
				binary.BigEndian.PutUint16(packet[:2], 2)
			}
			_, _ = server.WriteToUDP(packet, from)
		}
	}()
	owner := desyncBindingOwner{source: netip.MustParseAddr("192.168.20.2"), target: server.LocalAddr().(*net.UDPAddr).AddrPort(), process: "private/Discord.exe", inbound: "tun", route: "interface-A"}
	factory := func(ctx context.Context) (net.PacketConn, error) {
		return (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	}
	return server, owner, factory
}

func bindingDiscovery(id uint32) []byte {
	p := make([]byte, 74)
	binary.BigEndian.PutUint16(p[:2], 1)
	binary.BigEndian.PutUint16(p[2:4], 70)
	binary.BigEndian.PutUint32(p[4:8], id)
	return p
}

func bindingSession(t *testing.T, p *desyncBindingPool, o desyncBindingOwner, f func(context.Context) (net.PacketConn, error)) *desyncBindingSession {
	t.Helper()
	c, e := p.newSession(o, f)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.(*desyncBindingSession)
}

func bindingRoundtrip(t *testing.T, c net.PacketConn, target netip.AddrPort, data []byte) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, e := c.WriteTo(data, net.UDPAddrFromAddrPort(target)); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 65535)
	n, from, e := c.ReadFrom(buf)
	if e != nil {
		t.Fatal(e)
	}
	expected := append([]byte(nil), data...)
	if _, ok := desyncDiscovery(expected, 1); ok {
		binary.BigEndian.PutUint16(expected[:2], 2)
	}
	if !bytes.Equal(buf[:n], expected) || desyncAddrPort(from) != target {
		t.Fatalf("datagram changed: n=%d", n)
	}
	_ = c.SetReadDeadline(time.Time{})
}

func bindingNative(c *desyncBindingSession) netip.AddrPort { return desyncAddrPort(c.LocalAddr()) }

func TestDesyncBindingHandoverKeepsNativeSocketAndSeparatesDiscovery(t *testing.T) {
	server, owner, factory := bindingTestServer(t)
	p := newDesyncBindingPool()
	defer p.Close()
	old := bindingSession(t, p, owner, factory)
	bindingRoundtrip(t, old, owner.target, bindingDiscovery(1234))
	bindingRoundtrip(t, old, owner.target, []byte("initial video feedback"))
	native := bindingNative(old)
	next := bindingSession(t, p, owner, factory)
	bindingRoundtrip(t, next, owner.target, bindingDiscovery(1234))
	if bindingNative(next) != native {
		t.Fatal("discovery replaced external socket")
	}
	_, _ = server.WriteToUDP([]byte("old recipient until media handover"), net.UDPAddrFromAddrPort(native))
	_ = old.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 100)
	n, _, err := old.ReadFrom(b)
	if err != nil || string(b[:n]) != "old recipient until media handover" {
		t.Fatal("discovery stole media", err)
	}
	bindingRoundtrip(t, next, owner.target, []byte("new recipient"))
	// Late packets from an older association must not steal return traffic.
	_, _ = old.WriteTo([]byte("late control"), net.UDPAddrFromAddrPort(owner.target))
	_ = next.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = next.ReadFrom(b)
	if err != nil || string(b[:n]) != "late control" {
		t.Fatal("old control stole new recipient", err)
	}
	_ = old.Close()
	bindingRoundtrip(t, next, owner.target, []byte("after old closes"))
	if bindingNative(next) != native {
		t.Fatal("old close replaced native port")
	}
	stats := p.snapshot()
	if stats.NativeSockets != 1 || stats.Reuses != 1 || stats.Handovers != 1 || stats.Errors != 0 {
		t.Fatalf("unexpected binding counters: %+v", stats)
	}
}

func TestDesyncBindingIsolatesSSRCSourceProcessAndInbound(t *testing.T) {
	_, owner, factory := bindingTestServer(t)
	p := newDesyncBindingPool()
	defer p.Close()
	seen := map[netip.AddrPort]bool{}
	for i := 0; i < 6; i++ {
		o := owner
		id := uint32(111)
		switch i {
		case 1:
			id = 222
		case 2:
			o.source = netip.MustParseAddr("192.168.20.3")
		case 3:
			o.process = "another/Discord.exe"
		case 4:
			o.inbound = "other tun"
		case 5:
			o.route = "interface-B"
		}
		c := bindingSession(t, p, o, factory)
		bindingRoundtrip(t, c, o.target, bindingDiscovery(id))
		bindingRoundtrip(t, c, o.target, []byte{byte(i)})
		addr := bindingNative(c)
		if seen[addr] {
			t.Fatal("different identities share native socket")
		}
		seen[addr] = true
	}
	if p.snapshot().NativeSockets != 6 {
		t.Fatal(p.snapshot())
	}
}

func TestDesyncBindingNonDiscoveryRemainsPrivateAndChecksDestination(t *testing.T) {
	_, o, f := bindingTestServer(t)
	p := newDesyncBindingPool()
	defer p.Close()
	a, b := bindingSession(t, p, o, f), bindingSession(t, p, o, f)
	bindingRoundtrip(t, a, o.target, []byte("no discovery A"))
	bindingRoundtrip(t, b, o.target, []byte("no discovery B"))
	if bindingNative(a) == bindingNative(b) {
		t.Fatal("unidentified sessions were merged")
	}
	if _, err := a.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:1"))); err == nil {
		t.Fatal("accepted a different destination")
	}
}

func TestDesyncBindingLogicalDeadlinesDoNotAffectOtherSessions(t *testing.T) {
	_, o, f := bindingTestServer(t)
	p := newDesyncBindingPool()
	defer p.Close()
	a, b := bindingSession(t, p, o, f), bindingSession(t, p, o, f)
	bindingRoundtrip(t, a, o.target, bindingDiscovery(3))
	bindingRoundtrip(t, b, o.target, bindingDiscovery(3))
	bindingRoundtrip(t, b, o.target, []byte("new active"))
	result := make(chan error, 1)
	go func() { _, _, e := a.ReadFrom(make([]byte, 20)); result <- e }()
	time.Sleep(10 * time.Millisecond)
	_ = a.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
	select {
	case e := <-result:
		if !errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("changed read deadline did not interrupt read")
	}
	_ = a.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := a.WriteTo([]byte("expired"), net.UDPAddrFromAddrPort(o.target)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	bindingRoundtrip(t, b, o.target, []byte("other still live"))
	_ = a.Close()
	bindingRoundtrip(t, b, o.target, []byte("old timeout isolated"))
}

func TestDesyncBindingCloseExpiryAndNativeFailure(t *testing.T) {
	_, o, f := bindingTestServer(t)
	p := newDesyncBindingPool()
	defer p.Close()
	a := bindingSession(t, p, o, f)
	bindingRoundtrip(t, a, o.target, bindingDiscovery(5))
	_ = a.Close()
	p.sweep(time.Now().Add(desyncBindingIdle + time.Second))
	if p.snapshot().ActiveSockets != 0 {
		t.Fatal("closed associations leaked native socket")
	}
	b := bindingSession(t, p, o, f)
	bindingRoundtrip(t, b, o.target, bindingDiscovery(5))
	if p.snapshot().NativeSockets != 2 {
		t.Fatal("idle entry was reused")
	}
	p.mu.Lock()
	native := b.group.pc
	p.mu.Unlock()
	_ = native.Close()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		p.mu.Lock()
		closed := b.closed
		p.mu.Unlock()
		if closed {
			break
		}
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if p.snapshot().QueuedBytes != 0 {
		t.Fatal("payload buffers retained after Close")
	}
	if _, err := p.newSession(o, f); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestDesyncBindingShutdownCancelsInflightCreation(t *testing.T) {
	p := newDesyncBindingPool()
	entered := make(chan struct{})
	c := bindingSession(t, p, desyncBindingOwner{target: netip.MustParseAddrPort("127.0.0.1:12345")}, func(ctx context.Context) (net.PacketConn, error) { close(entered); <-ctx.Done(); return nil, ctx.Err() })
	written := make(chan error, 1)
	go func() { _, e := c.WriteTo(bindingDiscovery(1), net.UDPAddrFromAddrPort(c.owner.target)); written <- e }()
	<-entered
	closed := make(chan struct{})
	go func() { _ = p.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("adapter close blocked on creation")
	}
	if <-written == nil {
		t.Fatal("closed creation succeeded")
	}
}

func TestDesyncBindingMemoryAndMemberBounds(t *testing.T) {
	_, o, f := bindingTestServer(t)
	p := newDesyncBindingPool()
	defer p.Close()
	members := make([]*desyncBindingSession, 0, 9)
	for i := 0; i < 9; i++ {
		c := bindingSession(t, p, o, f)
		members = append(members, c)
		if i < 8 {
			bindingRoundtrip(t, c, o.target, bindingDiscovery(8))
		} else {
			if _, err := c.WriteTo(bindingDiscovery(8), net.UDPAddrFromAddrPort(o.target)); !errors.Is(err, errDesyncBindingLimit) {
				t.Fatal(err)
			}
		}
	}
	p.mu.Lock()
	packet := make([]byte, 65500)
	for _, c := range members {
		for i := 0; i < 64; i++ {
			p.enqueueLocked(c, packet)
		}
	}
	queued := p.stats.QueuedBytes
	p.mu.Unlock()
	if queued > desyncBindingMaxBytes {
		t.Fatal("queue budget exceeded")
	}
	if p.snapshot().Dropped == 0 {
		t.Fatal("overflow not observed")
	}
	_ = p.Close()
	if p.snapshot().QueuedBytes != 0 {
		t.Fatal("close did not free queues")
	}
}

func TestDesyncBindingFactoryFailureIsSafeForConcurrentAssociations(t *testing.T) {
	p := newDesyncBindingPool()
	defer p.Close()
	owner := desyncBindingOwner{target: netip.MustParseAddrPort("127.0.0.1:12345")}
	entered, release := make(chan struct{}), make(chan struct{})
	factory := func(context.Context) (net.PacketConn, error) {
		close(entered)
		<-release
		return nil, errors.New("synthetic bind failure")
	}
	a, b := bindingSession(t, p, owner, factory), bindingSession(t, p, owner, factory)
	var wg sync.WaitGroup
	wg.Add(2)
	errs := make(chan error, 2)
	go func() {
		defer wg.Done()
		_, e := a.WriteTo(bindingDiscovery(2), net.UDPAddrFromAddrPort(owner.target))
		errs <- e
	}()
	<-entered
	go func() {
		defer wg.Done()
		_, e := b.WriteTo(bindingDiscovery(2), net.UDPAddrFromAddrPort(owner.target))
		errs <- e
	}()
	until := time.Now().Add(time.Second)
	for {
		p.mu.Lock()
		attached := b.group != nil
		p.mu.Unlock()
		if attached {
			break
		}
		if time.Now().After(until) {
			t.Fatal("second association not attached")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	close(errs)
	for e := range errs {
		if e == nil {
			t.Fatal("failed bind accepted")
		}
	}
}

func TestDesyncBindingLibraryWindowDoesNotRestartOnHandover(t *testing.T) {
	_, o, factory := bindingTestServer(t)
	p := newDesyncBindingPool()
	defer p.Close()
	counters := &desync.UDPCounters{}
	opts := desync.UDPOptions{TTL: 4, Repeats: 1, Packets: 3, Counters: counters}
	if err := opts.Validate(); err != nil {
		t.Skip(err)
	}
	wrapped := func(ctx context.Context) (net.PacketConn, error) {
		pc, e := factory(ctx)
		if e != nil {
			return nil, e
		}
		c, e := desync.WrapPacketConn(pc, opts)
		if e != nil {
			_ = pc.Close()
		}
		return c, e
	}
	a, b := bindingSession(t, p, o, wrapped), bindingSession(t, p, o, wrapped)
	bindingRoundtrip(t, a, o.target, bindingDiscovery(91))
	bindingRoundtrip(t, a, o.target, []byte("first"))
	bindingRoundtrip(t, b, o.target, bindingDiscovery(91))
	_ = a.Close()
	bindingRoundtrip(t, b, o.target, []byte("new"))
	if got := counters.Snapshot(); got.FakePackets != 3 || got.FakeErrors != 0 {
		t.Fatalf("fake window restarted: %+v", got)
	}
	encoded, _ := json.Marshal(p.snapshot())
	if strings.Contains(string(encoded), o.source.String()) || strings.Contains(string(encoded), o.process) || strings.Contains(string(encoded), "ssrc") {
		t.Fatal("binding diagnostics leak identities")
	}
}

func TestDesyncBindingDeadlineBroadcastWakesConcurrentReaders(t *testing.T) {
	_, o, f := bindingTestServer(t)
	p := newDesyncBindingPool()
	defer p.Close()
	c := bindingSession(t, p, o, f)
	bindingRoundtrip(t, c, o.target, bindingDiscovery(7))
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { _, _, e := c.ReadFrom(make([]byte, 10)); results <- e }()
	}
	time.Sleep(10 * time.Millisecond)
	_ = c.SetReadDeadline(time.Now().Add(-time.Second))
	for i := 0; i < 2; i++ {
		select {
		case e := <-results:
			if !errors.Is(e, os.ErrDeadlineExceeded) {
				t.Fatal(e)
			}
		case <-time.After(time.Second):
			t.Fatal("deadline did not wake every reader")
		}
	}
}

type bindingHeldWriter struct {
	net.PacketConn
	entered, release chan struct{}
}

func (c *bindingHeldWriter) WriteTo(p []byte, a net.Addr) (int, error) {
	if string(p) == "hold" {
		close(c.entered)
		<-c.release
	}
	return c.PacketConn.WriteTo(p, a)
}

func TestDesyncBindingWriteQueueHonorsIndependentDeadline(t *testing.T) {
	_, o, f := bindingTestServer(t)
	p := newDesyncBindingPool()
	defer p.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	factory := func(ctx context.Context) (net.PacketConn, error) {
		c, e := f(ctx)
		return &bindingHeldWriter{PacketConn: c, entered: entered, release: release}, e
	}
	a, b := bindingSession(t, p, o, factory), bindingSession(t, p, o, factory)
	bindingRoundtrip(t, a, o.target, bindingDiscovery(4))
	bindingRoundtrip(t, b, o.target, bindingDiscovery(4))
	done := make(chan error, 1)
	go func() { _, e := a.WriteTo([]byte("hold"), net.UDPAddrFromAddrPort(o.target)); done <- e }()
	<-entered
	_ = b.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	_, err := b.WriteTo([]byte("deadline"), net.UDPAddrFromAddrPort(o.target))
	close(release)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}

func TestDesyncBindingNativeGroupLimit(t *testing.T) {
	_, o, f := bindingTestServer(t)
	p := newDesyncBindingPool()
	defer p.Close()
	for i := 0; i <= desyncBindingMaxGroups; i++ {
		owner := o
		owner.uid = uint32(i)
		c := bindingSession(t, p, owner, f)
		_, err := c.WriteTo(bindingDiscovery(6), net.UDPAddrFromAddrPort(o.target))
		if i < desyncBindingMaxGroups && err != nil {
			t.Fatal(err)
		}
		if i == desyncBindingMaxGroups && !errors.Is(err, errDesyncBindingLimit) {
			t.Fatal(err)
		}
	}
	if p.snapshot().NativeSockets != desyncBindingMaxGroups {
		t.Fatal(p.snapshot())
	}
}

func bindingMetadata() *C.Metadata {
	return &C.Metadata{
		NetWork: C.UDP, Type: C.TUN, Process: "Discord.exe", ProcessPath: `C:\private\Discord.exe`,
		SrcIP: netip.MustParseAddr("192.168.1.2"), SrcPort: 45000,
		DstIP: netip.MustParseAddr("1.1.1.1"), DstPort: 19330,
	}
}

// Only TUN sessions of a known process to a public IPv4 peer on a high port
// are pooled, and the local port the application replaces is not part of the
// owner.
func TestDesyncBindingOwnerScope(t *testing.T) {
	d := newTestDesync(t, DesyncOption{TLSRec: "1+s"})
	m := bindingMetadata()
	a, ok := d.bindingOwner(m)
	if !ok {
		t.Fatal("eligible session rejected")
	}
	if a.process != "c:/private/discord.exe" {
		t.Fatalf("process identity %q", a.process)
	}
	replacement := *m
	replacement.SrcPort++
	replacement.InPort++
	if b, _ := d.bindingOwner(&replacement); a != b {
		t.Fatal("a new local port prevented the handover")
	}
	nameOnly := *m
	nameOnly.ProcessPath = ""
	if b, ok := d.bindingOwner(&nameOnly); !ok || b.process != "discord.exe" {
		t.Fatal("a process known by name only was rejected")
	}
	other := *m
	other.ProcessPath = "/usr/bin/other"
	if b, _ := d.bindingOwner(&other); a == b {
		t.Fatal("two processes share an owner")
	}
	for name, mutate := range map[string]func(*C.Metadata){
		"inner":           func(m *C.Metadata) { m.Type = C.INNER },
		"socks":           func(m *C.Metadata) { m.Type = C.SOCKS5 },
		"tcp":             func(m *C.Metadata) { m.NetWork = C.TCP },
		"unknown process": func(m *C.Metadata) { m.Process, m.ProcessPath = "", "" },
		"low port":        func(m *C.Metadata) { m.DstPort = 443 },
		"private peer":    func(m *C.Metadata) { m.DstIP = netip.MustParseAddr("192.168.1.1") },
		"cgnat peer":      func(m *C.Metadata) { m.DstIP = netip.MustParseAddr("100.64.1.1") },
		"loopback v6":     func(m *C.Metadata) { m.DstIP = netip.MustParseAddr("::1") },
		"public v6":       func(m *C.Metadata) { m.DstIP = netip.MustParseAddr("2606:4700::1111") },
		"no source":       func(m *C.Metadata) { m.SrcIP = netip.Addr{} },
		"no source port":  func(m *C.Metadata) { m.SrcPort = 0 },
	} {
		c := *m
		mutate(&c)
		if _, ok := d.bindingOwner(&c); ok {
			t.Fatalf("%s: out-of-scope session pooled", name)
		}
	}
}

func TestDesyncBindingOptionAndCanceledListen(t *testing.T) {
	requireUDPFake(t)
	d := newTestDesync(t, DesyncOption{UDP: &DesyncUDPOption{TTL: 4, Repeats: 1, Packets: 3, StableBinding: true}})
	if d.bindings == nil {
		t.Fatal("stable-binding not enabled")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.ListenPacketContext(ctx, bindingMetadata()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if d.bindings.snapshot().NativeSockets != 0 {
		t.Fatal("a canceled listen opened a socket")
	}
	raw, err := d.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Desync struct {
			UDP struct {
				StableBinding bool                `json:"stable-binding"`
				Binding       *desyncBindingStats `json:"binding"`
			} `json:"udp"`
		} `json:"desync"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if !v.Desync.UDP.StableBinding || v.Desync.UDP.Binding == nil || !v.Desync.UDP.Binding.Enabled {
		t.Fatalf("binding diagnostics absent: %s", raw)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.bindings.newSession(desyncBindingOwner{}, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatal("Close of the outbound left the pool open")
	}
	plain := newTestDesync(t, DesyncOption{UDP: &DesyncUDPOption{TTL: 4}})
	if plain.bindings != nil {
		t.Fatal("pooling without the option")
	}
}

func TestDesyncBindingSustainedCorePacketConn(t *testing.T) {
	if os.Getenv("CITRUS_LONG_TESTS") == "" {
		t.Skip("75 seconds of traffic: set CITRUS_LONG_TESTS=1")
	}
	_, o, f := bindingTestServer(t)
	p := newDesyncBindingPool()
	defer p.Close()
	d := newTestDesync(t, DesyncOption{TLSRec: "1+s"})
	factory := func(ctx context.Context) (net.PacketConn, error) {
		pc, e := f(ctx)
		if e != nil {
			return nil, e
		}
		return d.loopBack.NewPacketConn(NewPacketConn(&desyncPacketConn{pc}, d)), nil
	}
	c := bindingSession(t, p, o, factory)
	bindingRoundtrip(t, c, o.target, bindingDiscovery(999))
	bindingRoundtrip(t, c, o.target, []byte("initial"))
	native := c.LocalAddr().String()
	started := time.Now()
	switched := false
	packets := 0
	for time.Since(started) < 75*time.Second {
		if !switched && time.Since(started) > 60*time.Second {
			next := bindingSession(t, p, o, factory)
			bindingRoundtrip(t, next, o.target, bindingDiscovery(999))
			bindingRoundtrip(t, next, o.target, []byte("handover"))
			_ = c.Close()
			c = next
			switched = true
			if c.LocalAddr().String() != native {
				t.Fatal("native address changed at minute boundary")
			}
		}
		bindingRoundtrip(t, c, o.target, bytes.Repeat([]byte{byte(packets)}, 1024))
		packets++
		time.Sleep(20 * time.Millisecond)
	}
	if !switched || p.snapshot().NativeSockets != 1 || p.snapshot().Handovers != 1 || packets < 2000 {
		t.Fatalf("sustained path not exercised: packets=%d stats=%+v", packets, p.snapshot())
	}
	t.Logf("one native socket, %d unchanged datagrams, handover after 60s, total=%s", packets, time.Since(started))
}
