package outboundgroup

import (
	"errors"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
)

// The failures are reported by hand and the start of the streak is moved back,
// so the test does not wait for the dial timeouts.
func testFailedWindow(t *testing.T, max int, gap time.Duration, failures int, want bool) {
	t.Helper()
	gb := NewGroupBase(GroupBaseOption{Name: "g", Type: C.Fallback, TestTimeout: 5000, MaxFailedTimes: max})
	checked := make(chan struct{}, failures)
	for i := 0; i < failures; i++ {
		gb.failedTestMux.Lock()
		gb.failedTime = gb.failedTime.Add(-gap)
		gb.failedTestMux.Unlock()
		gb.onDialFailed(C.Vless, errors.New("i/o timeout"), func() { checked <- struct{}{} })
		time.Sleep(50 * time.Millisecond) // counted in a goroutine
	}
	if got := len(checked) > 0; got != want {
		t.Fatalf("health check started: %v, want %v", got, want)
	}
}

// Connections made one after another each wait for the whole dial timeout, 5 s
// by default, as long as the test timeout: with the test timeout alone as the
// window the second failure always came too late.
func TestFailuresInARow(t *testing.T) {
	for _, tc := range []struct {
		name     string
		max      int
		gap      time.Duration
		failures int
		want     bool
	}{
		{"one is enough when max is 1", 1, 0, 1, true},
		{"one is not enough when max is 2", 2, 0, 1, false},
		{"at once, max 5", 5, 0, 5, true},
		{"one after another, max 2", 2, 5500 * time.Millisecond, 2, true},
		{"one after another, max 5", 5, 5500 * time.Millisecond, 5, true},
		{"rare failures never add up", 2, 16 * time.Second, 6, false},
	} {
		t.Run(tc.name, func(t *testing.T) { testFailedWindow(t, tc.max, tc.gap, tc.failures, tc.want) })
	}
}

// tcp-connect-timeout makes one failure longer.
func TestFailuresInARowWithALongDialTimeout(t *testing.T) {
	dialer.SetConnectBudget(15 * time.Second)
	defer dialer.SetConnectBudget(0)
	testFailedWindow(t, 2, 15200*time.Millisecond, 2, true)
	testFailedWindow(t, 2, 21*time.Second, 6, false)
}
