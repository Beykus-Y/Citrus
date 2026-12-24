package tunnel_test

import (
	"context"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/metacubex/mihomo/tunnel"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func openDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	return len(entries)
}

// The limit seen from the system: the descriptors, goroutines and memory of a
// burst of sessions with a slow Close stay within it, and all come back.
func TestTUNUDPLimitBoundsDescriptors(t *testing.T) {
	const limit, sources = 64, 3000
	o := &meteredOutbound{close: func(uint16) { time.Sleep(20 * time.Millisecond) }}
	setupMeteredTunnel(t, limit, o)
	node := newE2ENode(t)
	sendFrom(45999, node, []byte("warm up")) // the workers and the poller
	requireReceive(t, node, "warm up", 2*time.Second)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	descriptors, goroutines := openDescriptors(t), runtime.NumGoroutine()

	ctx, stop := context.WithCancel(context.Background())
	peaks := make(chan [2]int)
	go func() {
		var peak [2]int
		for ctx.Err() == nil {
			if entries, err := os.ReadDir("/proc/self/fd"); err == nil {
				peak[0] = max(peak[0], len(entries))
			}
			peak[1] = max(peak[1], runtime.NumGoroutine())
			time.Sleep(time.Millisecond)
		}
		peaks <- peak
	}()
	for i := range sources {
		sendFrom(uint16(46000+i), node, []byte("x"))
		time.Sleep(300 * time.Microsecond)
	}
	runtime.ReadMemStats(&after)
	stop()
	peak := <-peaks
	t.Logf("%d sources, limit %d: descriptors %d -> peak %d, goroutines %d -> peak %d, heap and stacks in use %d -> %d KiB",
		sources, limit, descriptors, peak[0], goroutines, peak[1],
		(before.HeapInuse+before.StackInuse)>>10, (after.HeapInuse+after.StackInuse)>>10)
	// one is the warm-up session, already in the count at the start
	assert.LessOrEqual(t, peak[0], descriptors+limit-1+8)

	tunnel.OnSuspend()
	require.Eventually(t, func() bool {
		closeUDPSessions()
		return tunnel.TUNUDPSessionCount() == 0 && openDescriptors(t) <= descriptors
	}, 10*time.Second, 10*time.Millisecond, "%d descriptors, %d at the start", openDescriptors(t), descriptors)
	require.Eventually(t, func() bool { return runtime.NumGoroutine() <= goroutines }, 5*time.Second, 10*time.Millisecond)
}
