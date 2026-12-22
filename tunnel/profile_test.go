package tunnel

import (
	"context"
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	R "github.com/metacubex/mihomo/rules"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// profileProxy is the part of a proxy or group that the matcher uses; leaf is
// what a group selects.
type profileProxy struct {
	C.Proxy
	name string
	kind C.AdapterType
	leaf C.Proxy
}

func (p *profileProxy) Name() string                     { return p.name }
func (p *profileProxy) Type() C.AdapterType              { return p.kind }
func (p *profileProxy) SupportUDP() bool                 { return true }
func (p *profileProxy) Unwrap(*C.Metadata, bool) C.Proxy { return p.leaf }

func setupProfile(t *testing.T, proxyList []*profileProxy, rules ...[3]string) {
	t.Helper()
	old := SnapshotRules()
	oldRules, oldMode := Rules(), Mode()
	t.Cleanup(func() {
		UpdateProxies(old.Proxies, old.Providers)
		UpdateRules(oldRules, old.SubRules, old.RuleProviders)
		SetMode(oldMode)
	})
	m := map[string]C.Proxy{}
	for _, p := range proxyList {
		m[p.name] = p
	}
	parsed := make([]C.Rule, 0, len(rules))
	for _, r := range rules {
		rule, err := R.ParseRule(r[0], r[1], r[2], nil, nil)
		require.NoError(t, err)
		parsed = append(parsed, rule)
	}
	UpdateProxies(m, nil)
	UpdateRules(parsed, nil, nil)
	SetMode(Rule)
}

// The route of the profile keeps the whole rule order: a rule before the
// group wins, a rule after it decides for what the group would carry, and the
// group's selection is never touched.
func TestResolveProfileKeepsRuleOrder(t *testing.T) {
	direct := &profileProxy{name: "DIRECT", kind: C.Direct}
	reject := &profileProxy{name: "REJECT", kind: C.Reject}
	pass := &profileProxy{name: "PASS", kind: C.Pass}
	server := &profileProxy{name: "server", kind: C.Vless}
	candidate := &profileProxy{name: "voice~f4", kind: C.Desync}
	group := &profileProxy{name: "voice", kind: C.Selector, leaf: candidate}
	setupProfile(t, []*profileProxy{direct, reject, pass, server, candidate, group},
		[3]string{"IN-NAME", "corporate", "REJECT"},
		[3]string{"NETWORK", "udp", "voice"},
		[3]string{"PROCESS-NAME", "Discord.exe", "server"},
		[3]string{"MATCH", "", "DIRECT"},
	)
	m := &C.Metadata{Type: C.TUN, NetWork: C.UDP, Process: "Discord.exe", DstIP: netip.MustParseAddr("104.29.1.1"), DstPort: 19299}
	ctx := context.Background()

	p, _, err := match(m.Clone(), C.RuleMatchHelper{})
	require.NoError(t, err)
	assert.Equal(t, "voice", p.Name(), "the live route")

	p, err = ResolveProfile(ctx, m.Clone(), "voice")
	require.NoError(t, err)
	assert.Equal(t, "server", p.Name(), "the rule after the group")
	assert.True(t, RoutesThrough(ctx, m.Clone(), "voice"))
	assert.Same(t, candidate, group.leaf, "the selection changed")

	// On PASS the live route is the one ResolveProfile gave.
	group.leaf = pass
	p, _, err = match(m.Clone(), C.RuleMatchHelper{})
	require.NoError(t, err)
	assert.Equal(t, "server", p.Name())
	assert.True(t, RoutesThrough(ctx, m.Clone(), "voice"), "a group on PASS is still reached")
	group.leaf = candidate

	corporate := m.Clone()
	corporate.InName = "corporate"
	p, err = ResolveProfile(ctx, corporate.Clone(), "voice")
	require.NoError(t, err)
	assert.Equal(t, "REJECT", p.Name(), "a rule before the group")
	assert.False(t, RoutesThrough(ctx, corporate, "voice"))

	other := m.Clone()
	other.Process = "Other.exe"
	p, err = ResolveProfile(ctx, other.Clone(), "voice")
	require.NoError(t, err)
	assert.Equal(t, "DIRECT", p.Name())

	tcp := m.Clone()
	tcp.NetWork = C.TCP
	assert.False(t, RoutesThrough(ctx, tcp, "voice"), "no rule leads TCP to the group")
	assert.False(t, RoutesThrough(ctx, m.Clone(), "nothing"))
}

// A group reached through another one is passed over too: the outer
// selector picks it.
func TestResolveProfileNestedGroup(t *testing.T) {
	direct := &profileProxy{name: "DIRECT", kind: C.Direct}
	server := &profileProxy{name: "server", kind: C.Vless}
	inner := &profileProxy{name: "sites", kind: C.Selector, leaf: &profileProxy{name: "sites~split", kind: C.Desync}}
	outer := &profileProxy{name: "choice", kind: C.Selector, leaf: inner}
	setupProfile(t, []*profileProxy{direct, server, inner, outer},
		[3]string{"DOMAIN-SUFFIX", "example.com", "choice"},
		[3]string{"MATCH", "", "server"},
	)
	m := &C.Metadata{NetWork: C.TCP, Type: C.INNER, Host: "www.example.com", DstPort: 443}
	p, err := ResolveProfile(context.Background(), m.Clone(), "sites")
	require.NoError(t, err)
	assert.Equal(t, "server", p.Name())
	assert.True(t, RoutesThrough(context.Background(), m.Clone(), "sites"))

	outer.leaf = server
	assert.False(t, RoutesThrough(context.Background(), m.Clone(), "sites"), "the outer selector left the group")
}

func TestResolveProfileNeedsRules(t *testing.T) {
	direct := &profileProxy{name: "DIRECT", kind: C.Direct}
	setupProfile(t, []*profileProxy{direct}, [3]string{"MATCH", "", "DIRECT"})
	m := &C.Metadata{NetWork: C.TCP, Type: C.INNER, Host: "example.com", DstPort: 443}

	_, err := ResolveProfile(context.Background(), m.Clone(), "")
	assert.Error(t, err)
	special := m.Clone()
	special.SpecialProxy = "DIRECT"
	_, err = ResolveProfile(context.Background(), special, "group")
	assert.Error(t, err)
	SetMode(Global)
	_, err = ResolveProfile(context.Background(), m.Clone(), "group")
	assert.Error(t, err)
	assert.False(t, RoutesThrough(context.Background(), m.Clone(), "group"))
}
