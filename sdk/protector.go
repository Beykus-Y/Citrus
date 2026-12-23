package sdk

import (
	"errors"
	"syscall"

	"github.com/metacubex/mihomo/component/dialer"
)

// SocketProtector is normally implemented using Android VpnService.protect.
// Called on a core network goroutine for each applicable socket. It must not
// block or call SDK methods, and must return false if protection fails.
type SocketProtector interface{ Protect(fd int32) bool }

func SetSocketProtector(p SocketProtector) error {
	mu.Lock()
	defer mu.Unlock()
	if err := requireInit(); err != nil {
		return err
	}
	if configActive != nil {
		return errors.New("stop Citrus before replacing the socket protector")
	}
	protector = p
	if p == nil {
		dialer.SetEmbeddedSocketHook(nil)
		return nil
	}
	dialer.SetEmbeddedSocketHook(func(network, address string, conn syscall.RawConn) error {
		var ok bool
		if err := conn.Control(func(fd uintptr) {
			if fd <= uintptr(0x7fffffff) {
				ok = p.Protect(int32(fd))
			}
		}); err != nil {
			return err
		}
		if !ok {
			return errors.New("platform socket protection failed")
		}
		return nil
	})
	return nil
}
