package executor

import (
	"errors"
	"fmt"
	"io"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// CheckEmbeddedListeners verifies the built-in client endpoints and configured
// inbounds after applying config. The executor historically logs listener
// errors rather than returning them; an embedding app must get an error.
func CheckEmbeddedListeners(cfg *config.Config) error {
	g := cfg.General
	if err := listener.CheckEmbeddedPorts(g.Port, g.SocksPort, g.MixedPort); err != nil {
		return err
	}
	if failed := listener.FailedInboundListeners(); failed != 0 {
		return fmt.Errorf("%d configured inbound listener(s) failed", failed)
	}
	return nil
}

// StopEmbedded stops the core's runtime without exiting the host process.
// The SDK closes its own TUN listener before calling this method. Long-lived
// process globals (cache and core background accounting) remain available for
// a subsequent Initialize/Start with the same home directory.
func StopEmbedded() error {
	mux.Lock()
	defer mux.Unlock()
	tunnel.OnSuspend()
	var errs []error
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		if err := c.Close(); err != nil {
			errs = append(errs, err)
		}
		return true
	})
	// EndEmbeddedFlows has already canceled admission and closed pending TCP
	// handshakes. Closing tracked outbounds above unblocks established relays.
	tunnel.WaitEmbeddedFlows()
	updateListeners(&config.General{}, nil, true)
	listener.PatchTunnel(nil, tunnel.Tunnel)
	listener.Cleanup()
	resolver.StoreFakePoolState()
	resolver.ResetEmbeddedConnections()
	updateDNS(&config.DNS{}, false)
	updateNTP(&config.NTP{})
	oldProxies, oldProviders := tunnel.UpdateProxies(nil, nil)
	_, _, oldRuleProviders := tunnel.UpdateRules(nil, nil, nil)
	tunnel.UpdateListeners(nil)
	closeOne := func(o any) {
		if c, ok := o.(io.Closer); ok {
			if err := c.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for _, provider := range oldProviders {
		closeOne(provider)
		for _, proxy := range provider.Proxies() {
			closeOne(proxy)
		}
	}
	for _, provider := range oldRuleProviders {
		closeOne(provider)
	}
	for _, proxy := range oldProxies {
		closeOne(proxy)
	}
	closeRemovedWireGuardDevices(map[string]C.Proxy{}, nil)
	statistic.DefaultManager.ResetStatistic()
	return errors.Join(errs...)
}
