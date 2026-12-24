package sdk

import (
	"context"
	"errors"
	"github.com/metacubex/mihomo/listener/accept"
	"github.com/metacubex/mihomo/tunnel"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/hub/executor"
)

var state atomic.Pointer[string]

func setState(v string) { state.Store(&v) }

// State is always available, including while a network provider is pending.
func State() string {
	if s := state.Load(); s != nil {
		return *s
	}
	return "uninitialized"
}

type operation struct {
	context.Context
	cancel context.CancelFunc
}

var activeOperation atomic.Pointer[operation]

func beginOperation() error {
	stopGate.Lock()
	defer stopGate.Unlock()
	if stopGate.pending != nil || State() == "stopping" {
		return errors.New("stop Citrus before starting another operation")
	}
	ctx, cancel := context.WithCancel(context.Background())
	activeOperation.Store(&operation{ctx, cancel})
	if State() == "stopped" {
		setState("starting")
	}
	return nil
}
func endOperation() {
	if o := activeOperation.Swap(nil); o != nil {
		o.cancel()
	}
	if State() == "starting" {
		setState("stopped")
	}
}
func applyCancelable(cfg *config.Config, ready func() error) error {
	o := activeOperation.Load()
	if o != nil && o.Err() != nil {
		return o.Err()
	}
	if o == nil {
		return executor.ApplyEmbeddedConfig(cfg, ready)
	}
	// Initial() and the teardown of its watcher are not concurrent. Cancel only
	// its request here, then let the ordinary teardown close it after Initial returns.
	canceled := make(chan struct{})
	stop := context.AfterFunc(o, func() {
		defer close(canceled)
		cancelProviderIO(cfg)
	})
	defer func() {
		if !stop() {
			<-canceled
		}
	}()
	return executor.ApplyEmbeddedConfig(cfg, func() error {
		if err := o.Err(); err != nil {
			return err
		}
		if ready != nil {
			return ready()
		}
		return nil
	})
}

type stopping struct {
	done chan struct{}
	err  error
}

var stopGate struct {
	sync.Mutex
	pending *stopping
}

// Stop cancels a provider load before waiting on lifecycle serialization.
// A non-cooperative transport cannot block the caller or overlap a new run:
// on a drain timeout the engine stays suspended and Stop may be retried.
func Stop() error {
	stopGate.Lock()
	q := stopGate.pending
	if q == nil {
		if s := State(); s == "running" || s == "starting" {
			setState("stopping")
		}
		if o := activeOperation.Load(); o != nil {
			o.cancel()
		}
		q = &stopping{done: make(chan struct{})}
		stopGate.pending = q
		go func() {
			mu.Lock()
			q.err = stopLocked()
			mu.Unlock()
			stopGate.Lock()
			stopGate.pending = nil
			close(q.done)
			stopGate.Unlock()
		}()
	}
	stopGate.Unlock()
	timer := time.NewTimer(1500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-q.done:
		return q.err
	case <-timer.C:
		return context.DeadlineExceeded
	}
}

type acceptedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *acceptedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.done); return err }
func beginFlows() error {
	if err := tunnel.BeginEmbeddedFlows(); err != nil {
		setState("stopping")
		return err
	}
	return nil
}

func trackAccepted() {
	accept.SetConnectionHook(func(c net.Conn, closed func() bool) net.Conn {
		done, ok := tunnel.TrackTCPIngress(c, closed)
		if !ok {
			return nil
		}
		if done == nil {
			return c
		}
		return &acceptedConn{Conn: c, done: done}
	})
}

// Cancel I/O only; callers close providers after their operations have returned.
func cancelProviderIO(cfg *config.Config) {
	if cfg == nil {
		return
	}
	for _, v := range cfg.Providers {
		if c, ok := v.(interface{ Cancel() }); ok {
			c.Cancel()
		}
	}
	for _, v := range cfg.RuleProviders {
		if c, ok := v.(interface{ Cancel() }); ok {
			c.Cancel()
		}
	}
}
