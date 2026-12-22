package tunnel

// The route of the profile behind an overlay group.
//
// A client that puts its own selector in front of the rules of a
// subscription (a desync selector for some sites, say) needs to know where a
// connection would go without that selector: whether the subscription would
// carry it through a server, or send it DIRECT or nowhere. Setting the
// selector to PASS would answer that for every connection at once and change
// the live route. ResolveProfile answers it for one connection, with every
// rule through the group passed over as PASS would, and selects nothing.

import (
	"context"
	"errors"
	"fmt"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

// ResolveProfile returns the proxy a connection with metadata would take if
// the proxy named group were on PASS. The rules match as for a connection:
// rule providers, sub-rules, IN-NAME and the process and address rules, with
// the process the metadata carries (it is not looked up). A host is resolved
// when a rule needs its address. Rule mode only. metadata may be changed
// (address, rematch): pass a copy.
func ResolveProfile(ctx context.Context, metadata *C.Metadata, group string) (C.Proxy, error) {
	proxy, _, err := resolveProfile(ctx, metadata, group)
	return proxy, err
}

// RoutesThrough tells whether a connection with metadata reaches the proxy
// named group by the rules: a rule whose chain goes through the group matches
// before the route is decided, whatever the group selects now, PASS included.
// metadata may be changed: pass a copy.
func RoutesThrough(ctx context.Context, metadata *C.Metadata, group string) bool {
	_, reached, err := resolveProfile(ctx, metadata, group)
	return err == nil && reached
}

func resolveProfile(ctx context.Context, metadata *C.Metadata, group string) (C.Proxy, bool, error) {
	if group == "" {
		return nil, false, errors.New("no group to pass over")
	}
	if Mode() != Rule {
		return nil, false, fmt.Errorf("the route of the profile needs rule mode, not %s", Mode())
	}
	if metadata.SpecialProxy != "" {
		return nil, false, fmt.Errorf("the inbound routes to %s, not by the rules", metadata.SpecialProxy)
	}
	configMux.RLock()
	curProxies := proxies
	configMux.RUnlock()

	resolved := false
	if node, ok := resolver.DefaultHosts.Search(metadata.Host, false); ok {
		metadata.DstIP, _ = node.RandIP()
		resolved = true
	}
	helper := C.RuleMatchHelper{
		ResolveIP: func() {
			if resolved || metadata.Host == "" || metadata.Resolved() || ctx.Err() != nil {
				return
			}
			resolved = true
			if ip, err := resolver.ResolveIP(ctx, metadata.Host); err == nil {
				metadata.DstIP = ip
				metadata.DstIPChecked = true
			}
		},
		CheckPassRule: func(adapterName string) bool {
			for a := curProxies[adapterName]; a != nil; a = a.Unwrap(metadata, false) {
				if a.Type() == C.PassRule {
					return true
				}
			}
			return false
		},
	}
	proxy, _, reached, err := matchRoute(metadata, helper, group)
	return proxy, reached, err
}
