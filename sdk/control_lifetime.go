package sdk

import (
	"context"
	"errors"
	"github.com/metacubex/mihomo/tunnel"
)

// In-process handlers use the exact same admission/drain boundary as packet
// work. Holding the lifecycle mutex during a stream would prevent Stop.
func beginControl() (context.Context, func(), error) {
	ready := func() bool { return State() == "running" && tunnel.Status() == tunnel.Running }
	if !ready() {
		return nil, nil, errors.New("Citrus is not running")
	}
	ctx, done, err := tunnel.BindDNSContext(context.Background())
	if err != nil {
		return nil, nil, err
	}
	if !ready() {
		done()
		return nil, nil, errors.New("Citrus is stopping")
	}
	return ctx, done, nil
}
