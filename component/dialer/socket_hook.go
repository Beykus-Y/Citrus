package dialer

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
)

// SocketControl
// never change type traits because it's used in CMFA
type SocketControl func(network, address string, conn syscall.RawConn) error

// DefaultSocketHook
// never change type traits because it's used in CMFA
var DefaultSocketHook SocketControl

// EmbeddedSocketHook provides the SDK with a synchronized callback. The legacy
// variable remains unchanged for existing external clients.
var embeddedSocketHook atomic.Pointer[SocketControl]

func SetEmbeddedSocketHook(hook SocketControl) {
	if hook == nil {
		embeddedSocketHook.Store(nil)
		return
	}
	embeddedSocketHook.Store(&hook)
}

func activeSocketHook() SocketControl {
	if hook := embeddedSocketHook.Load(); hook != nil {
		return *hook
	}
	return DefaultSocketHook
}

func socketHookToToDialer(dialer *net.Dialer, hook SocketControl) {
	addControlToDialer(dialer, func(ctx context.Context, network, address string, c syscall.RawConn) error {
		return hook(network, address, c)
	})
}

func socketHookToListenConfig(lc *net.ListenConfig, hook SocketControl) {
	addControlToListenConfig(lc, func(ctx context.Context, network, address string, c syscall.RawConn) error {
		return hook(network, address, c)
	})
}
