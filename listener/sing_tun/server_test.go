package sing_tun

import (
	"errors"
	"net"
	"testing"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	LC "github.com/metacubex/mihomo/listener/config"

	tun "github.com/metacubex/sing-tun"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeTunnel satisfies both tunnel interfaces New asserts; none of its methods
// are reached on the error paths tested here.
type fakeTunnel struct{}

func (fakeTunnel) HandleTCPConn(net.Conn, *C.Metadata)                 {}
func (fakeTunnel) HandleUDPPacket(C.UDPPacket, *C.Metadata)            {}
func (fakeTunnel) NatTable() C.NatTable                                { return nil }
func (fakeTunnel) Providers() map[string]P.ProxyProvider               { return nil }
func (fakeTunnel) RuleProviders() map[string]P.RuleProvider            { return nil }
func (fakeTunnel) RuleUpdateCallback() *utils.Callback[P.RuleProvider] { return nil }

// auto-redirect without auto-route must be reported as a config error before
// anything is started, not panic in the deferred cleanup with a nil Listener.
func TestNewAutoRedirectRequiresAutoRoute(t *testing.T) {
	if !supportRedirect {
		t.Skip("auto-redirect is not supported on this platform")
	}
	l, err := New(LC.Tun{Enable: true, AutoRedirect: true, AutoRoute: false}, fakeTunnel{})
	if err == nil {
		t.Fatal("expected an error for auto-redirect without auto-route")
	}
	if l != nil {
		t.Fatal("expected a nil listener on error")
	}
}

func TestClaimRoutingMarkKeepsUserMark(t *testing.T) {
	const mark = int32(0x2024)
	old := dialer.DefaultRoutingMark.Swap(mark) // user configured the same value as the auto-redirect output mark
	t.Cleanup(func() { dialer.DefaultRoutingMark.Store(old) })

	l := &Listener{}
	require.Error(t, l.claimRoutingMark(mark))
	require.NoError(t, l.Close()) // what the deferred cleanup in New does
	assert.Equal(t, mark, dialer.DefaultRoutingMark.Load())
}

func TestClaimRoutingMarkReleasedOnClose(t *testing.T) {
	old := dialer.DefaultRoutingMark.Swap(0)
	t.Cleanup(func() { dialer.DefaultRoutingMark.Store(old) })

	l := &Listener{}
	require.NoError(t, l.claimRoutingMark(0x2024))
	assert.Equal(t, int32(0x2024), dialer.DefaultRoutingMark.Load())
	require.NoError(t, l.Close())
	assert.Equal(t, int32(0), dialer.DefaultRoutingMark.Load())
}

type fakeStack struct {
	startErr error
	closed   bool
}

func (s *fakeStack) Start() error { return s.startErr }
func (s *fakeStack) Close() error { s.closed = true; return nil }

func TestStartStackFailureClosedByListener(t *testing.T) {
	stack := &fakeStack{startErr: errors.New("inet6 listen failed")}
	l := &Listener{}
	require.Error(t, l.startStack(stack))
	require.NoError(t, l.Close())
	assert.True(t, stack.closed, "a stack whose Start failed must still be closed")
}

// The Android native callback can require privileged package metadata.
// The same selection runs on every OS so it can also be exercised on CI Linux.
func TestExternalDeviceNeverRequiresAndroidPackageDB(t *testing.T) {
	type supplied struct{ tun.Tun }
	denied := errors.New("package DB inaccessible")
	calls := 0
	native := func(*tun.Options) error { calls++; return denied }
	if err := prepareAndroidTunRules(supplied{}, &tun.Options{}, native); err != nil || calls != 0 {
		t.Fatalf("external TUN consulted native state: %v / %d", err, calls)
	}
	if err := prepareAndroidTunRules(supplied{}, &tun.Options{IncludePackage: []string{"example.app"}}, native); err == nil || calls != 0 {
		t.Fatal("package rules on an already established TUN must fail explicitly")
	}
	if err := prepareAndroidTunRules(nil, &tun.Options{}, native); !errors.Is(err, denied) || calls != 1 {
		t.Fatal("native TUN must preserve the CLI's rule preparation")
	}
}
