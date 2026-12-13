package sockopttest

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// otherUID owns the sockets of the other user (nobody on Debian).
const otherUID = 65534

// RequireUDPPortClosedToOtherUsers checks that a socket of another user cannot
// bind the UDP port with SO_REUSEADDR and SO_REUSEPORT, neither on the
// wildcard addresses nor on loopback, the more specific address that would
// receive the datagrams sent there. It skips the test unless it runs as root.
func RequireUDPPortClosedToOtherUsers(t *testing.T, port uint16) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("a socket of another user needs root")
	}
	for _, addr := range []netip.Addr{
		netip.IPv6Unspecified(),
		netip.IPv4Unspecified(),
		netip.MustParseAddr("127.0.0.1"),
		netip.IPv6Loopback(),
	} {
		err := bindUDPAsOtherUser(netip.AddrPortFrom(addr, port))
		require.ErrorIs(t, err, unix.EADDRINUSE, "bind %s as uid %d", addr, otherUID)
	}
}

// bindUDPAsOtherUser binds a UDP socket of otherUID to addr with SO_REUSEADDR
// and SO_REUSEPORT, as a process of that user taking over the port would,
// closes it and returns the error of the bind.
//
// A socket belongs to the fsuid of the thread that creates it, so the socket
// is made on a locked thread switched to otherUID. The goroutine ends without
// unlocking it, and the runtime then ends the thread instead of reusing it.
func bindUDPAsOtherUser(addr netip.AddrPort) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		errc <- bindOnThisThreadAsOtherUser(addr)
	}()
	return <-errc
}

func bindOnThisThreadAsOtherUser(addr netip.AddrPort) error {
	// setfsuid reports no errors: a call with an invalid uid returns the
	// fsuid in place, which shows whether the switch happened.
	_ = unix.Setfsuid(otherUID)
	if fsuid, _ := unix.SetfsuidRetUid(-1); fsuid != otherUID {
		return fmt.Errorf("fsuid is %d, not %d: no CAP_SETUID", fsuid, otherUID)
	}

	family := unix.AF_INET6
	var sa unix.Sockaddr = &unix.SockaddrInet6{Port: int(addr.Port()), Addr: addr.Addr().As16()}
	if addr.Addr().Is4() {
		family = unix.AF_INET
		sa = &unix.SockaddrInet4{Port: int(addr.Port()), Addr: addr.Addr().As4()}
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for _, opt := range []int{unix.SO_REUSEADDR, unix.SO_REUSEPORT} {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, opt, 1); err != nil {
			return err
		}
	}
	return unix.Bind(fd, sa)
}
