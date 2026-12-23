//go:build linux || android

package sdk

import (
	"errors"
	"fmt"
	"runtime"
	"sync"

	LC "github.com/metacubex/mihomo/listener/config"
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
		if f&unix.IFF_TUN == 0 || f&unix.IFF_NO_PI == 0 || f&unix.IFF_VNET_HDR != 0 {
			_ = unix.Close(dup)
			return nil, errors.New("expected raw IP TUN, without packet-info or virtio header")
		}
	}
	// Keep the existing LinuxTUN interface. Mipstack recognizes native
	// kernel TUN devices and handles RX checksum offload accordingly. An
	// ordinary os.File/io.ReadWriter loses this distinction and could drop
	// otherwise valid traffic whose checksum was not filled by the kernel.
	// sing-tun's native external-FD path adopts dup without creating or
	// configuring an OS interface; DNSModeDisabled prevents DNS mutations.
	native, err := tun.New(tun.Options{FileDescriptor: dup, DNSMode: tun.DNSModeDisabled})
	if err != nil {
		_ = unix.Close(dup)
		return nil, fmt.Errorf("open supplied TUN: %w", err)
	}
	device, ok := native.(tun.LinuxTUN)
	if !ok {
		_ = native.Close()
		return nil, errors.New("native TUN does not implement LinuxTUN")
	}
	return &fdDevice{LinuxTUN: device}, nil
}

// NewWithDevice consumes the descriptor and may close on an early failure;
// make repeated Close harmless, including cleanup in Start's error path.
type fdDevice struct {
	tun.LinuxTUN
	once sync.Once
	err  error
}

func (d *fdDevice) Close() error {
	d.once.Do(func() { d.err = d.LinuxTUN.Close() })
	return d.err
}

// The borrowed FD is configured by the host. Dynamic route sets cannot be
// synchronized to a VpnService from this API; reject rather than pretend
// they were installed. Static address/route options are host-owned.
func (d *fdDevice) configureTun(o *LC.Tun) error {
	if len(o.RouteAddressSet)+len(o.RouteExcludeAddressSet) > 0 {
		return errors.New("the platform TUN requires static host routes; route-address-set is unsupported")
	}
	if o.MTU == 0 {
		o.MTU = 1500
	}
	o.DNSMode = "disabled"
	return nil
}

var _ tun.LinuxTUN = (*fdDevice)(nil)
