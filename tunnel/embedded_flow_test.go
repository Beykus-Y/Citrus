package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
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
