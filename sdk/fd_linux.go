//go:build linux || android

package sdk

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"

	"github.com/metacubex/sing-tun"
	"golang.org/x/sys/unix"
)

// VpnService supplies a non-blocking raw-IP TUN, without a PI header. Never
// change flags on a duplicate (the open file description is shared).
func newFDDevice(fd int32) (tun.Tun, error) {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return nil, fmt.Errorf("read TUN fd flags: %w", err)
	}
	if flags&unix.O_NONBLOCK == 0 {
		return nil, errors.New("platform TUN must be nonblocking")
	}
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, fmt.Errorf("duplicate TUN fd: %w", err)
	}
	var st unix.Stat_t
	if err = unix.Fstat(dup, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR {
		_ = unix.Close(dup)
		return nil, errors.New("platform TUN fd must be a character device")
	}
	// On Linux/Android this ioctl confirms packet framing where the platform
	// permits it. Android VPN SELinux may block introspection; the platform
	// contract still requires a genuine VpnService descriptor.
	ifr, err := unix.NewIfreq("")
	if err == nil {
		err = unix.IoctlIfreq(dup, unix.TUNGETIFF, ifr)
	}
	if err != nil {
		if runtime.GOOS != "android" || (!errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EACCES)) {
			_ = unix.Close(dup)
			return nil, fmt.Errorf("query TUN framing: %w", err)
		}
	} else {
		f := ifr.Uint16()
		if f&unix.IFF_TUN == 0 || f&unix.IFF_NO_PI == 0 {
			_ = unix.Close(dup)
			return nil, errors.New("expected raw IP TUN, without packet-info header")
		}
	}
	return &fdDevice{File: os.NewFile(uintptr(dup), "citrus-host-tun")}, nil
}

// NewWithDevice consumes the descriptor and may close on an early failure;
// make repeated Close harmless, including cleanup in Start's error path.
type fdDevice struct {
	*os.File
	once sync.Once
	err  error
}

func (d *fdDevice) Close() error {
	d.once.Do(func() { d.err = d.File.Close() })
	return d.err
}
