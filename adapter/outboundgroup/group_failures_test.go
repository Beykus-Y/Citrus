package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/singledo"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/Nemu-x/desync"
	"github.com/stretchr/testify/require"
)

// dialProxy is a server whose dial ends with err, or waits for the context
// when hang is set. Without both it connects.
type dialProxy struct {
	urlTestProxy
	hang bool
	err  error
}

func (p *dialProxy) Type() C.AdapterType     { return C.Vless }
func (p *dialProxy) Adapter() C.ProxyAdapter { return p }

func (p *dialProxy) wait(ctx context.Context) error {
	if p.hang {
		<-ctx.Done()
		return fmt.Errorf("connect error: %s", ctx.Err()) // many outbounds drop the cause
	}
	return p.err
}

func (p *dialProxy) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	if err := p.wait(ctx); err != nil {
		return nil, err
	}
	a, b := net.Pipe()
	_ = b.Close()
	return outbound.NewConn(a, outbound.NewDirect()), nil
}

func (p *dialProxy) ListenPacketContext(ctx context.Context, _ *C.Metadata) (C.PacketConn, error) {
	if err := p.wait(ctx); err != nil {
		return nil, err
	}
	return nil, errors.New("no packet conn in this test")
}

// slowCheckProvider counts the health checks, each of which lasts until release
// is closed.
type slowCheckProvider struct {
	urlTestProvider
	checks  atomic.Int32
	release chan struct{}
}

func (p *slowCheckProvider) HealthCheck() {
	p.checks.Add(1)
	<-p.release
}

type failureGroup interface {
	C.ProxyAdapter
	base() *GroupBase
}

type fallbackGroup struct{ *Fallback }
type urlTestGroup struct{ *URLTest }
type loadBalanceGroup struct{ *LoadBalance }
type chainGroup struct{ *Chain }

func (g fallbackGroup) base() *GroupBase    { return g.GroupBase }
func (g urlTestGroup) base() *GroupBase     { return g.GroupBase }
func (g loadBalanceGroup) base() *GroupBase { return g.GroupBase }
func (g chainGroup) base() *GroupBase       { return g.GroupBase }

func newFailureGroup(kind C.AdapterType, member C.Proxy) failureGroup {
	gb := NewGroupBase(GroupBaseOption{
		Name:           "g",
		Type:           kind,
		MaxFailedTimes: 100,
		Providers:      []P.ProxyProvider{&urlTestProvider{proxies: []C.Proxy{member}, version: 1}},
		EmptyFallback:  &urlTestProxy{name: "COMPATIBLE"},
	})
	switch kind {
	case C.Fallback:
		return fallbackGroup{&Fallback{GroupBase: gb}}
	case C.URLTest:
		return urlTestGroup{&URLTest{GroupBase: gb, fastSingle: singledo.NewSingle[C.Proxy](time.Second)}}
	case C.LoadBalance:
		return loadBalanceGroup{&LoadBalance{GroupBase: gb, strategyFn: strategyRoundRobin("")}}
	default:
		return chainGroup{&Chain{GroupBase: gb, hops: []C.Proxy{member}}}
	}
}

func failuresOf(gb *GroupBase) int {
	gb.failedTestMux.Lock()
	defer gb.failedTestMux.Unlock()
	return gb.failedTimes
}

func deadMember(name string) *dialProxy {
	return &dialProxy{urlTestProxy: urlTestProxy{name: name, alive: true, delay: 10}}
}

// Whoever asked for the connection went away: a DNS server that lost the race,
// an application that closed its socket. The server is not to blame. A deadline
// that passed is its failure.
func TestCanceledDialIsNoFailure(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest, C.LoadBalance, C.Relay} {
		for _, canceled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s canceled=%v", kind, canceled), func(t *testing.T) {
				member := deadMember("a")
				member.hang = true
				g := newFailureGroup(kind, member)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
				defer cancel()
				want := 1
				if canceled {
					cancel()
					want = 0
				}
				_, err := g.DialContext(ctx, &C.Metadata{})
				require.Error(t, err)
				time.Sleep(100 * time.Millisecond) // counted in a goroutine
				require.Equal(t, want, failuresOf(g.base()))
			})
		}
	}
}

func TestCanceledPacketDialIsNoFailure(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest} {
		for _, canceled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s canceled=%v", kind, canceled), func(t *testing.T) {
				member := deadMember("a")
				member.hang = true
				g := newFailureGroup(kind, member)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
				defer cancel()
				want := 1
				if canceled {
					cancel()
					want = 0
				}
				_, err := g.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP})
				require.Error(t, err)
				time.Sleep(100 * time.Millisecond)
				require.Equal(t, want, failuresOf(g.base()))
			})
		}
	}
}

// Desync fakes wait for each other, that says nothing about the server.
func TestFakeBusyIsNoFailure(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest, C.LoadBalance} {
		t.Run(kind.String(), func(t *testing.T) {
			member := deadMember("a")
			member.err = fmt.Errorf("%w: no slot", desync.ErrFakeBusy)
			g := newFailureGroup(kind, member)
			_, err := g.DialContext(context.Background(), &C.Metadata{})
			require.ErrorIs(t, err, desync.ErrFakeBusy)
			time.Sleep(100 * time.Millisecond)
			require.Zero(t, failuresOf(g.base()))
		})
	}
}

// Failures count in a row. A connection without a first write to wait for is a
// success as soon as it is dialed.
func TestSuccessEndsTheStreakWithoutHandshake(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Fallback, C.URLTest} {
		t.Run(kind.String(), func(t *testing.T) {
			g := newFailureGroup(kind, deadMember("a"))
			gb := g.base()
			gb.failedTestMux.Lock()
			gb.failedTimes, gb.failedTime = 4, time.Now()
			gb.failedTestMux.Unlock()
			conn, err := g.DialContext(context.Background(), &C.Metadata{})
			require.NoError(t, err)
			_ = conn.Close()
			require.Zero(t, failuresOf(gb))
		})
	}
}

// Many failures at once start one health check, and dials that fail or succeed
// while it runs do not wait for it.
func TestOneHealthCheckAtOnce(t *testing.T) {
	provider := &slowCheckProvider{release: make(chan struct{})}
	gb := NewGroupBase(GroupBaseOption{Name: "g", Type: C.Fallback, MaxFailedTimes: 1, Providers: []P.ProxyProvider{provider}})

	var checks sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 64; i++ {
		checks.Add(1)
		go func() {
			defer checks.Done()
			<-start
			gb.healthCheck()
		}()
	}
	close(start)
	for i := 0; i < 64; i++ {
		gb.onDialFailed(C.Vless, errors.New("i/o timeout"), gb.healthCheck)
	}
	time.Sleep(100 * time.Millisecond)

	free := make(chan struct{})
	go func() {
		gb.onDialSuccess()
		_ = failuresOf(gb)
		close(free)
	}()
	select {
	case <-free:
	case <-time.After(5 * time.Second):
		t.Error("a dial waits for the health check")
	}
	require.EqualValues(t, 1, provider.checks.Load())

	close(provider.release)
	checks.Wait()
	require.Eventually(t, func() bool { return failuresOf(gb) == 0 }, 5*time.Second, 10*time.Millisecond)
}

// For the race detector: the counter is written by dials and by health checks.
func TestFailureCounterRace(t *testing.T) {
	provider := &slowCheckProvider{release: make(chan struct{})}
	close(provider.release)
	gb := NewGroupBase(GroupBaseOption{Name: "g", Type: C.Fallback, MaxFailedTimes: 3, Providers: []P.ProxyProvider{provider}})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				gb.onDialFailed(C.Vless, errors.New("i/o timeout"), gb.healthCheck)
				if j%5 == 0 {
					gb.onDialSuccess()
				}
			}
		}()
	}
	wg.Wait()
}

// For the race detector: the selection comes from the API while dials read it.
func TestSelectionRace(t *testing.T) {
	provider := &urlTestProvider{proxies: []C.Proxy{deadMember("a"), deadMember("b"), &urlTestProxy{name: "dead"}}, version: 1}
	gb := NewGroupBase(GroupBaseOption{Name: "g", Type: C.Fallback, Providers: []P.ProxyProvider{provider}})
	for name, g := range map[string]interface {
		ForceSet(string)
		Now() string
	}{"fallback": &Fallback{GroupBase: gb}, "select": &Selector{GroupBase: gb}} {
		t.Run(name, func(t *testing.T) {
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 200; i++ {
					g.ForceSet([]string{"a", "b", "dead"}[i%3])
				}
			}()
			for i := 0; i < 200; i++ {
				require.NotEmpty(t, g.Now())
			}
			wg.Wait()
			g.ForceSet("b")
			require.Equal(t, "b", g.Now())
		})
	}
}

// The random picks of sticky-sessions can miss the members that are alive.
func TestStickySessionsFindsAlive(t *testing.T) {
	proxies := []C.Proxy{&urlTestProxy{name: "dead-a"}, &urlTestProxy{name: "dead-b"}, &urlTestProxy{name: "alive", alive: true, delay: 10}}
	pick := strategyStickySessions("", getKey)
	for i := 0; i < 300; i++ {
		m := &C.Metadata{Host: fmt.Sprintf("site%d.example", i)}
		require.Equal(t, "alive", pick(proxies, m, true).Name(), "site %d", i)
	}
}
