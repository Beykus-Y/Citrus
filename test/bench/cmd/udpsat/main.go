// Command udpsat saturates the UDP side of the core the way TUN does, without
// a TUN device: it hands the tunnel datagrams of many local sources with
// inbound type TUN, each source a session with an outbound of its own (DIRECT
// to the echo ports of `cmp sink`), and reads what that costs the process.
//
// It is one repetition of the "tun-udp" row of the revision comparison
// (test/bench/compare, REVS): run.sh builds it inside every revision that is
// compared, so it may only use what all of them have, the standard library
// and the exported API of adapter, rules and tunnel. The result has the JSON
// form of a `cmp measure` run.
package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// udpResult: keep in sync with test/bench/compare/cmd/cmp/udp.go.
type udpResult struct {
	Sources       int     `json:"sources"`
	BaseFDs       int     `json:"base_fds"`
	PeakFDs       int     `json:"peak_fds"`
	PeakGo        int     `json:"peak_goroutines"`
	PeakRSS       uint64  `json:"peak_rss"`
	EndSessions   int     `json:"end_sessions"` // counted by the tunnel's statistics after the burst
	Delivered     float64 `json:"delivered"`    // share of the first datagrams that were answered
	BurstAlloc    uint64  `json:"burst_alloc_bytes"`
	NewP50        float64 `json:"new_session_p50_ms"`
	NewP95        float64 `json:"new_session_p95_ms"`
	NewP99        float64 `json:"new_session_p99_ms"`
	ActiveLoss    float64 `json:"active_loss"` // of the sessions that were active before and during the burst
	ActiveP50     float64 `json:"active_p50_ms"`
	ActiveP99     float64 `json:"active_p99_ms"`
	DrainMs       float64 `json:"drain_ms"` // closing every session until the descriptors are back
	DrainLeft     int     `json:"drain_left_fds"`
	SteadyPPS     float64 `json:"steady_pps"`
	SteadyCPUUs   float64 `json:"steady_cpu_us_per_packet"`
	SteadyAlloc   float64 `json:"steady_alloc_bytes_per_packet"`
	SteadyGCs     uint32  `json:"steady_gcs"`
	SteadyDropped int64   `json:"steady_restarts"` // windows started again after a lost datagram
}

type result struct {
	Server    string     `json:"server"`
	Proto     string     `json:"proto"`
	Rep       int        `json:"rep"`
	Start     time.Time  `json:"start"`
	UDP       *udpResult `json:"udp,omitempty"`
	Anomalies []string   `json:"anomalies,omitempty"`
	Seconds   float64    `json:"seconds"`
	Error     string     `json:"error,omitempty"`
}

func main() {
	var (
		server  = flag.String("server", "rev-A", "label")
		rep     = flag.Int("rep", 1, "repetition number (label)")
		out     = flag.String("out", "", "result JSON path")
		sink    = flag.String("sink", "10.77.0.20:9000", "first UDP echo port of cmp sink (udpPorts in a row)")
		ports   = flag.Int("sink-ports", 8, "number of echo ports")
		sources = flag.Int("sources", 20000, "sources of the burst, a session each")
		rate    = flag.Int("rate", 10000, "new sources per second in the burst")
		active  = flag.Int("active", 200, "sessions that exchange a datagram every 100 ms before and during the burst")
		steady  = flag.Int("steady", 1000, "sessions of the steady phase")
		dur     = flag.Duration("dur", 5*time.Second, "measured window of the steady phase")
	)
	flag.Parse()
	log.SetLevel(log.WARNING)
	res := result{Server: *server, Proto: "tun-udp", Rep: *rep, Start: time.Now()}
	dst, err := netip.ParseAddrPort(*sink)
	if err == nil {
		b := &bench{res: &res, dst: dst, ports: *ports}
		res.UDP, err = b.run(*sources, *rate, *active, *steady, *dur)
	}
	if err != nil {
		res.Error = err.Error()
	}
	res.Seconds = time.Since(res.Start).Seconds()
	js, _ := json.MarshalIndent(res, "", "  ")
	if *out != "" {
		if werr := os.WriteFile(*out, append(js, '\n'), 0o644); werr != nil {
			fmt.Fprintln(os.Stderr, "udpsat:", werr)
			os.Exit(1)
		}
	}
	fmt.Println(string(js))
	if err != nil {
		fmt.Fprintln(os.Stderr, "udpsat:", err)
		os.Exit(1)
	}
}

type bench struct {
	res   *result
	dst   netip.AddrPort
	ports int
	next  uint32 // source addresses handed out
}

const headerSize = 16 // sequence number, send time

// source is one local socket behind TUN.
type source struct {
	src  *net.UDPAddr
	dst  netip.AddrPort
	seq  atomic.Uint64
	size int
	// onReply runs on the session's reader goroutine.
	onReply func(s *source, seq uint64, rtt time.Duration)
}

func (b *bench) newSource(size int, onReply func(*source, uint64, time.Duration)) *source {
	n := b.next
	b.next++
	return &source{
		src: &net.UDPAddr{IP: net.IPv4(172, 19, byte(n>>16), byte(n>>8)), Port: 10000 + int(n&0xff)},
		dst: netip.AddrPortFrom(b.dst.Addr(), b.dst.Port()+uint16(int(n)%b.ports)), size: size, onReply: onReply,
	}
}

func (s *source) send() {
	data := make([]byte, s.size)
	binary.BigEndian.PutUint64(data, s.seq.Add(1))
	binary.BigEndian.PutUint64(data[8:], uint64(time.Since(epoch)))
	ip, _ := netip.AddrFromSlice(s.src.IP.To4())
	tunnel.Tunnel.HandleUDPPacket(&packet{data: data, s: s}, &C.Metadata{
		NetWork: C.UDP, Type: C.TUN, InName: "tun",
		SrcIP: ip, SrcPort: uint16(s.src.Port), DstIP: s.dst.Addr(), DstPort: s.dst.Port(),
	})
}

var epoch = time.Now()

type packet struct {
	data []byte
	s    *source
}

func (p *packet) Data() []byte        { return p.data }
func (p *packet) Drop()               {}
func (p *packet) LocalAddr() net.Addr { return p.s.src }
func (p *packet) WriteBack(b []byte, _ net.Addr) (int, error) {
	if len(b) >= headerSize {
		sent := time.Duration(binary.BigEndian.Uint64(b[8:]))
		p.s.onReply(p.s, binary.BigEndian.Uint64(b), time.Since(epoch)-sent)
	}
	return len(b), nil
}

type samples struct {
	mu sync.Mutex
	v  []time.Duration
}

func (s *samples) add(d time.Duration) {
	s.mu.Lock()
	s.v = append(s.v, d)
	s.mu.Unlock()
}

func (s *samples) pct(q float64) float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.v) == 0 {
		return 0
	}
	slices.Sort(s.v)
	return float64(s.v[max(0, int(math.Ceil(q*float64(len(s.v))))-1)]) / 1e6
}

func (b *bench) run(sources, rate, active, steady int, dur time.Duration) (*udpResult, error) {
	match, err := rules.ParseRule("MATCH", "", "DIRECT", nil, nil)
	if err != nil {
		return nil, err
	}
	tunnel.UpdateProxies(map[string]C.Proxy{"DIRECT": adapter.NewProxy(outbound.NewDirect())}, nil)
	tunnel.UpdateRules([]C.Rule{match}, nil, nil)
	tunnel.OnRunning()

	// warm up, and check that the echo answers
	var got atomic.Int64
	for i := 0; i < 50 && got.Load() < 32; i++ {
		b.newSource(64, func(*source, uint64, time.Duration) { got.Add(1) }).send()
		time.Sleep(20 * time.Millisecond)
	}
	if got.Load() == 0 {
		return nil, fmt.Errorf("no answer from the echo at %s", b.dst)
	}
	res := &udpResult{Sources: sources}
	time.Sleep(200 * time.Millisecond)
	warm := openSessions()
	closeSessions()
	waitFor(5*time.Second, func() bool { return openSessions() == 0 })
	runtime.GC()
	res.BaseFDs = fds()
	if warm == 0 || res.BaseFDs == 0 {
		return nil, fmt.Errorf("cannot count: %d sessions, %d descriptors", warm, res.BaseFDs)
	}

	b.burst(res, sources, rate, active)

	t0 := time.Now()
	closeSessions()
	// a session that was being dialed when the others were closed
	if !waitFor(30*time.Second, func() bool {
		if openSessions() > 0 {
			closeSessions()
		}
		return fds() <= res.BaseFDs
	}) {
		b.anomaly("30s after closing every session %d descriptors are left of %d", fds(), res.BaseFDs)
	}
	res.DrainMs = float64(time.Since(t0)) / 1e6
	res.DrainLeft = max(0, fds()-res.BaseFDs)

	if err := b.steady(res, steady, dur); err != nil {
		return res, err
	}
	return res, nil
}

func (b *bench) anomaly(f string, a ...any) {
	b.res.Anomalies = append(b.res.Anomalies, fmt.Sprintf(f, a...))
}

// burst opens a session for every one of sources at rate per second, next to
// sessions that keep exchanging datagrams.
func (b *bench) burst(res *udpResult, sources, rate, active int) {
	var activeSent, activeGot atomic.Int64
	activeRTT := &samples{}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < active; i++ {
		s := b.newSource(200, func(_ *source, _ uint64, rtt time.Duration) {
			activeGot.Add(1)
			activeRTT.add(rtt)
		})
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(i) * 100 * time.Millisecond / time.Duration(active))
			t := time.NewTicker(100 * time.Millisecond)
			defer t.Stop()
			for {
				activeSent.Add(1)
				s.send()
				select {
				case <-stop:
					return
				case <-t.C:
				}
			}
		}()
	}
	time.Sleep(time.Second)

	monitor := make(chan struct{})
	var mwg sync.WaitGroup
	mwg.Add(1)
	go func() {
		defer mwg.Done()
		for {
			res.PeakFDs = max(res.PeakFDs, fds())
			res.PeakGo = max(res.PeakGo, runtime.NumGoroutine())
			res.PeakRSS = max(res.PeakRSS, rss())
			select {
			case <-monitor:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()

	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	newRTT := &samples{}
	var answered atomic.Int64
	start := time.Now()
	for i := 0; i < sources; i++ {
		if d := time.Until(start.Add(time.Duration(i) * time.Second / time.Duration(rate))); d > time.Millisecond {
			time.Sleep(d)
		}
		b.newSource(64, func(_ *source, _ uint64, rtt time.Duration) {
			answered.Add(1)
			newRTT.add(rtt)
		}).send()
	}
	time.Sleep(time.Second)
	runtime.ReadMemStats(&m1)
	res.EndSessions = openSessions()
	close(monitor)
	mwg.Wait()
	close(stop)
	wg.Wait()
	time.Sleep(200 * time.Millisecond)

	res.BurstAlloc = m1.TotalAlloc - m0.TotalAlloc
	res.Delivered = float64(answered.Load()) / float64(sources)
	res.NewP50, res.NewP95, res.NewP99 = newRTT.pct(0.5), newRTT.pct(0.95), newRTT.pct(0.99)
	res.ActiveP50, res.ActiveP99 = activeRTT.pct(0.5), activeRTT.pct(0.99)
	if n := activeSent.Load(); n > 0 {
		res.ActiveLoss = float64(n-activeGot.Load()) / float64(n)
	}
}

// steady keeps two datagrams of 1200 bytes in flight on every session: each
// answer sends the next one.
func (b *bench) steady(res *udpResult, sessions int, dur time.Duration) error {
	var replies, restarts atomic.Int64
	var stopped atomic.Bool
	type state struct {
		s    *source
		last atomic.Int64
	}
	all := make([]*state, sessions)
	for i := range all {
		st := &state{}
		st.s = b.newSource(1200, func(s *source, _ uint64, _ time.Duration) {
			replies.Add(1)
			st.last.Store(int64(time.Since(epoch)))
			if !stopped.Load() {
				s.send()
			}
		})
		all[i] = st
	}
	done := make(chan struct{})
	go func() { // the core drops datagrams when its queues are full: start again
		defer close(done)
		for !stopped.Load() {
			now := int64(time.Since(epoch))
			for i, st := range all {
				if now-st.last.Load() > int64(200*time.Millisecond) {
					restarts.Add(1)
					st.last.Store(now)
					st.s.send()
					st.s.send()
				}
				if i%50 == 49 {
					time.Sleep(time.Millisecond) // not all at once into the queues
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	time.Sleep(2 * time.Second)
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	r0, c0, t0, n0 := replies.Load(), cpuTime(), time.Now(), restarts.Load()
	time.Sleep(dur)
	r1, c1, el, n1 := replies.Load(), cpuTime(), time.Since(t0), restarts.Load()
	runtime.ReadMemStats(&m1)
	stopped.Store(true)
	<-done
	n := float64(r1 - r0)
	if n == 0 {
		return fmt.Errorf("steady phase: no answers")
	}
	res.SteadyPPS = n / el.Seconds()
	res.SteadyCPUUs = float64(c1-c0) / 1e3 / n
	res.SteadyAlloc = float64(m1.TotalAlloc-m0.TotalAlloc) / n
	res.SteadyGCs = m1.NumGC - m0.NumGC
	res.SteadyDropped = n1 - n0
	return nil
}

func openSessions() (n int) {
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		n++
		return true
	})
	return n
}

func closeSessions() {
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		_ = c.Close()
		return true
	})
}

func waitFor(d time.Duration, ok func() bool) bool {
	for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return true
		}
	}
	return ok()
}

// The process as Linux sees it; 0 elsewhere (the harness runs in containers).

func fds() int {
	d, err := os.Open("/proc/self/fd")
	if err != nil {
		return 0
	}
	defer d.Close()
	names, _ := d.Readdirnames(-1)
	return len(names) - 1 // without the one of the directory itself
}

func rss() uint64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.ParseUint(f[1], 10, 64)
	return n * uint64(os.Getpagesize())
}

func cpuTime() time.Duration {
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0
	}
	_, rest, _ := strings.Cut(string(b), ") ")
	f := strings.Fields(rest)
	if len(f) < 13 {
		return 0
	}
	user, _ := strconv.ParseInt(f[11], 10, 64)
	sys, _ := strconv.ParseInt(f[12], 10, 64)
	return time.Duration(user+sys) * 10 * time.Millisecond
}
