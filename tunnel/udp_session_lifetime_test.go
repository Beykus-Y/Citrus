package tunnel_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/sniffer"
	C "github.com/metacubex/mihomo/constant"
	snifferTypes "github.com/metacubex/mihomo/constant/sniffer"
	"github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// meteredOutbound is DIRECT that counts what its UDP sessions really hold: a
// dial until it returns, a socket until its Close returns.
type meteredOutbound struct {
	*outbound.Direct

	dialing, held, peak, canceled atomic.Int64

	// the hooks are nil or safe for concurrent use
	dial  func(ctx context.Context, src uint16) error
	write func(src uint16) error
	close func(src uint16) // before the socket is closed
	after func(src uint16) // after it, still inside Close
}

func (o *meteredOutbound) hold() {
	n := o.held.Add(1)
	for {
		peak := o.peak.Load()
		if n <= peak || o.peak.CompareAndSwap(peak, n) {
			return
		}
	}
}

func (o *meteredOutbound) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	o.hold()
	o.dialing.Add(1)
	defer o.dialing.Add(-1)
	if o.dial != nil {
		if err := o.dial(ctx, metadata.SrcPort); err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				o.canceled.Add(1)
			}
			o.held.Add(-1)
			return nil, err
		}
	}
	pc, err := o.Direct.ListenPacketContext(ctx, metadata)
	if err != nil {
		o.held.Add(-1)
		return nil, err
	}
	return &meteredPacketConn{PacketConn: pc, o: o, src: metadata.SrcPort}, nil
}

type meteredPacketConn struct {
	C.PacketConn
	o    *meteredOutbound
	src  uint16
	once sync.Once
}

func (c *meteredPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.o.write != nil {
		if err := c.o.write(c.src); err != nil {
			return 0, err
		}
	}
	return c.PacketConn.WriteTo(b, addr)
}

func (c *meteredPacketConn) Close() error {
	c.once.Do(func() {
		if c.o.close != nil {
			c.o.close(c.src)
		}
		_ = c.PacketConn.Close()
		if c.o.after != nil {
			c.o.after(c.src)
		}
		c.o.held.Add(-1)
	})
	return nil
}

func setupMeteredTunnel(t *testing.T, limit int, o *meteredOutbound) {
	t.Helper()
	o.Direct = outbound.NewDirect()
	match, err := rules.ParseRule("MATCH", "", "DIRECT", nil, nil)
	require.NoError(t, err)
	tunnel.UpdateProxies(map[string]C.Proxy{"DIRECT": adapter.NewProxy(o)}, nil)
	tunnel.UpdateRules([]C.Rule{match}, nil, nil)
	tunnel.OnRunning()
	restore := tunnel.OverrideTUNUDPSessionLimit(limit)
	t.Cleanup(func() {
		tunnel.OnSuspend()
		tunnel.UpdateRules(nil, nil, nil)
		require.Eventually(t, func() bool {
			closeUDPSessions()
			return tunnel.TUNUDPSessionCount() == 0 && o.held.Load() == 0
		}, 10*time.Second, 10*time.Millisecond, "%d sessions counted, %d outbounds held", tunnel.TUNUDPSessionCount(), o.held.Load())
		restore()
	})
}

// sendFrom sends data through TUN from a local port, without a pause.
func sendFrom(port uint16, dst *e2eNode, data []byte) {
	src := netip.AddrPortFrom(netip.MustParseAddr("192.168.1.40"), port)
	tunnel.Tunnel.HandleUDPPacket(
		&e2ePacket{data: bytes.Clone(data), src: net.UDPAddrFromAddrPort(src)},
		&C.Metadata{
			NetWork: C.UDP, Type: C.TUN,
			SrcIP: src.Addr(), SrcPort: src.Port(),
			DstIP: dst.addr.Addr(), DstPort: dst.addr.Port(),
		})
}

func requireReceive(t *testing.T, node *e2eNode, want string, within time.Duration) {
	t.Helper()
	buf := make([]byte, 2048)
	require.NoError(t, node.conn.SetReadDeadline(time.Now().Add(within)))
	n, _, err := node.conn.ReadFromUDP(buf)
	require.NoError(t, err, "waiting for %q", want)
	require.Equal(t, want, string(buf[:n]))
}

// A socket whose Close has not returned is still a socket: with a slow Close
// the limit must hold for the sessions being closed too.
func TestTUNUDPLimitCountsClosingSockets(t *testing.T) {
	o := &meteredOutbound{close: func(uint16) { time.Sleep(100 * time.Millisecond) }}
	setupMeteredTunnel(t, 8, o)
	node := newE2ENode(t)
	for port := range uint16(64) {
		sendFrom(43000+port, node, []byte("x"))
		time.Sleep(time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	t.Logf("limit 8, peak of dialing, open and closing outbounds: %d", o.peak.Load())
	assert.LessOrEqual(t, o.peak.Load(), int64(8))
}

// A session closed by the limit while it is dialed gives the dial up.
func TestTUNUDPLimitCancelsPendingDial(t *testing.T) {
	o := &meteredOutbound{dial: func(ctx context.Context, _ uint16) error {
		<-ctx.Done()
		return ctx.Err()
	}}
	setupMeteredTunnel(t, 4, o)
	node := newE2ENode(t)
	for port := range uint16(4) {
		sendFrom(43100+port, node, []byte("x"))
	}
	require.Eventually(t, func() bool { return o.dialing.Load() == 4 }, 2*time.Second, time.Millisecond)
	sendFrom(43104, node, []byte("x"))
	time.Sleep(500 * time.Millisecond)
	t.Logf("limit 4, canceled dials: %d, pending: %d, peak: %d", o.canceled.Load(), o.dialing.Load(), o.peak.Load())
	assert.Equal(t, int64(1), o.canceled.Load(), "the dial of the closed session is canceled")
	assert.LessOrEqual(t, o.peak.Load(), int64(4))
}

// Only a datagram that went out is activity: a session whose sends all fail
// is closed before one that has exchanged datagrams since.
func TestTUNUDPLimitIgnoresUnsentDatagrams(t *testing.T) {
	const broken, working, fresh = 43201, 43202, 43203
	var failed atomic.Int64
	closed := make(chan uint16, 8)
	o := &meteredOutbound{
		write: func(src uint16) error {
			if src == broken {
				failed.Add(1)
				return errors.New("unreachable")
			}
			return nil
		},
		close: func(src uint16) { closed <- src },
	}
	setupMeteredTunnel(t, 2, o)
	node := newE2ENode(t)
	sendFrom(broken, node, []byte("lost"))
	require.Eventually(t, func() bool { return failed.Load() == 1 }, 2*time.Second, time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	sendFrom(working, node, []byte("works"))
	requireReceive(t, node, "works", 2*time.Second)
	time.Sleep(20 * time.Millisecond)
	sendFrom(broken, node, []byte("lost"))
	require.Eventually(t, func() bool { return failed.Load() == 2 }, 2*time.Second, time.Millisecond)
	sendFrom(fresh, node, []byte("fresh"))
	select {
	case src := <-closed:
		assert.Equal(t, uint16(broken), src, "the session that sends nothing is closed")
	case <-time.After(2 * time.Second):
		t.Fatal("no session was closed")
	}
}

// The next datagram of a closed session opens it again at once, not after the
// old outbound is through with its Close, and the cleanup of the old session
// leaves the new one alone.
func TestTUNUDPSessionReopensDuringSlowClose(t *testing.T) {
	const slow, other, third = 43301, 43302, 43303
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	var slowCloses, slowDials atomic.Int64
	o := &meteredOutbound{
		dial: func(_ context.Context, src uint16) error {
			if src == slow {
				slowDials.Add(1)
			}
			return nil
		},
		after: func(src uint16) {
			if src == slow && slowCloses.Add(1) == 1 {
				<-release
			}
		},
	}
	setupMeteredTunnel(t, 3, o)
	t.Cleanup(unblock) // runs before the cleanup of setupMeteredTunnel
	node := newE2ENode(t)
	for _, port := range []uint16{slow, other, third} {
		sendFrom(port, node, []byte("open"))
		requireReceive(t, node, "open", 2*time.Second)
		time.Sleep(5 * time.Millisecond)
	}
	sendFrom(43304, node, []byte("evicts the slow one"))
	require.Eventually(t, func() bool { return slowCloses.Load() == 1 }, 2*time.Second, time.Millisecond)
	requireReceive(t, node, "evicts the slow one", 2*time.Second)

	sendFrom(slow, node, []byte("again"))
	requireReceive(t, node, "again", 2*time.Second)
	unblock()
	time.Sleep(100 * time.Millisecond)
	sendFrom(slow, node, []byte("still there"))
	requireReceive(t, node, "still there", 2*time.Second)
	assert.Equal(t, int64(2), slowDials.Load(), "the cleanup of the old session closed the new one")
}

// A session that waits for the rest of a QUIC handshake is given up as well:
// the sniff ends and nothing is dialed.
func TestTUNUDPLimitCancelsPendingSniff(t *testing.T) {
	var dials atomic.Int64
	o := &meteredOutbound{dial: func(context.Context, uint16) error { dials.Add(1); return nil }}
	setupMeteredTunnel(t, 1, o)
	dispatcher, err := sniffer.NewDispatcher(&sniffer.Config{
		Enable:      true,
		ParsePureIp: true,
		Sniffers:    map[snifferTypes.Type]sniffer.SnifferConfig{snifferTypes.QUIC: {}},
	})
	require.NoError(t, err)
	off, err := sniffer.NewDispatcher(&sniffer.Config{})
	require.NoError(t, err)
	tunnel.UpdateSniffer(dispatcher)
	t.Cleanup(func() { tunnel.UpdateSniffer(off) })

	node := newE2ENode(t)
	// sendFrom sends to the port of node, which the sniffer does not cover, so
	// the datagram for the sniffer goes to 443, where nothing answers
	quic := *node
	quic.addr = netip.AddrPortFrom(node.addr.Addr(), 443)
	// a 0-RTT packet: the ClientHello is still to come
	zeroRTT, err := hex.DecodeString("de0000000108c2751a596bd51c6e004041948ab7d9d493e9e1e9902a7734534fb9eaddc70ca7f821d1b5" +
		"8a406b23ba9db1d03266ae74765b03fac21c284fd50cb0a3d1ca71d8c3cabef5553dd1cb748ac662")
	require.NoError(t, err)
	sendFrom(43401, &quic, zeroRTT)
	time.Sleep(100 * time.Millisecond)
	require.Zero(t, dials.Load(), "the session waits for the sniffer")
	require.Equal(t, 1, tunnel.TUNUDPSessionCount())

	start := time.Now()
	sendFrom(43402, node, []byte("next"))
	requireReceive(t, node, "next", 2*time.Second)
	assert.Less(t, time.Since(start), time.Second, "sniffing gives up after 3 s by itself")
	assert.EqualValues(t, 1, dials.Load(), "the session closed while sniffed is not dialed")
}

// Many sessions at once from many inbound goroutines, with a slow dial and a
// slow Close, over a reload that lowers and raises the limit.
func TestTUNUDPLimitConcurrentBurst(t *testing.T) {
	const limit, sources = 64, 2000
	o := &meteredOutbound{
		dial:  func(context.Context, uint16) error { time.Sleep(time.Millisecond); return nil },
		close: func(uint16) { time.Sleep(2 * time.Millisecond) },
	}
	setupMeteredTunnel(t, limit, o)
	node := newE2ENode(t)
	goroutines := runtime.NumGoroutine()
	var peakGoroutines int
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := range 2 {
				for i := worker; i < sources; i += 8 {
					sendFrom(uint16(44000+i), node, []byte{byte(round)})
					if i%64 == worker {
						time.Sleep(time.Millisecond)
					}
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for running := true; running; {
		select {
		case <-done:
			running = false
		case <-time.After(5 * time.Millisecond):
			require.NoError(t, tunnel.SetTUNUDPSessionLimit(limit/2))
			require.NoError(t, tunnel.SetTUNUDPSessionLimit(limit))
		}
		peakGoroutines = max(peakGoroutines, runtime.NumGoroutine()-goroutines)
	}
	t.Logf("peak outbounds %d, peak goroutines over the start %d", o.peak.Load(), peakGoroutines)
	assert.LessOrEqual(t, o.peak.Load(), int64(limit))
	// the slots with dial, reader and closer, the queue, the waiting sessions
	assert.LessOrEqual(t, peakGoroutines, 3*limit+64+2*limit+32)

	// everything still works, and nothing is left when the sessions end
	time.Sleep(50 * time.Millisecond)
	o.peak.Store(0)
	for _, b := range node.received() {
		require.Len(t, b, 1)
	}
	sendFrom(43999, node, []byte("after"))
	requireReceive(t, node, "after", 2*time.Second)
	tunnel.OnSuspend()
	require.Eventually(t, func() bool {
		closeUDPSessions()
		return tunnel.TUNUDPSessionCount() == 0 && o.held.Load() == 0
	}, 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool { return runtime.NumGoroutine() <= goroutines+8 }, 5*time.Second, 10*time.Millisecond,
		"%d goroutines, %d at the start", runtime.NumGoroutine(), goroutines)
}

// A suspended tunnel (a reload) opens no sessions, keeps those it has, and a
// lower limit closes the oldest of them.
func TestTUNUDPSessionsOverReload(t *testing.T) {
	o := &meteredOutbound{}
	setupMeteredTunnel(t, 4, o)
	node := newE2ENode(t)
	for port := range uint16(4) {
		sendFrom(43500+port, node, []byte("open"))
		requireReceive(t, node, "open", 2*time.Second)
		time.Sleep(5 * time.Millisecond)
	}
	tunnel.OnSuspend()
	sendFrom(43510, node, []byte("suspended"))
	require.NoError(t, tunnel.SetTUNUDPSessionLimit(2))
	require.Eventually(t, func() bool { return tunnel.TUNUDPSessionCount() == 2 && o.held.Load() == 2 }, 2*time.Second, time.Millisecond)
	tunnel.OnRunning()
	require.Eventually(t, func() bool {
		return slices.Equal(udpSessionSources(C.TUN), []uint16{43502, 43503})
	}, 2*time.Second, time.Millisecond, "%v", udpSessionSources(C.TUN))
	sendFrom(43503, node, []byte("kept"))
	requireReceive(t, node, "kept", 2*time.Second)
	assert.EqualValues(t, 4, o.peak.Load())
}

func TestSetTUNUDPSessionLimit(t *testing.T) {
	t.Cleanup(tunnel.OverrideTUNUDPSessionLimit(tunnel.TUNUDPSessionLimit()))
	require.NoError(t, tunnel.SetTUNUDPSessionLimit(7))
	assert.Equal(t, 7, tunnel.TUNUDPSessionLimit())
	assert.Error(t, tunnel.SetTUNUDPSessionLimit(-1))
	assert.Equal(t, 7, tunnel.TUNUDPSessionLimit())
	require.NoError(t, tunnel.SetTUNUDPSessionLimit(0))
	assert.Equal(t, tunnel.DefaultTUNUDPSessionLimit, tunnel.TUNUDPSessionLimit(), "0 is the default, not unlimited")
}
