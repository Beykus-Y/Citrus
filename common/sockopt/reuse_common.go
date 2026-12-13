package sockopt

import (
	"net"
	"syscall"
)

func RawConnReuseaddr(rc syscall.RawConn) (err error) {
	var innerErr error
	err = rc.Control(func(fd uintptr) {
		innerErr = reuseControl(fd)
	})

	if innerErr != nil {
		err = innerErr
	}
	return
}

// UDPReuseaddr keeps the name mihomo's UDP listeners call after the bind, so
// that the listeners of each upstream sync get this behavior as they are. It
// does not set SO_REUSEADDR: on a UDP socket that lets a socket of any user
// that sets it too bind the port, and one bound to a more specific address
// (127.0.0.1 over 0.0.0.0) receives the datagrams sent there instead of the
// listener. It only sets SO_REUSEPORT on Linux (see RawConnReuseport), which
// shares the port with sockets of the listener's own user.
func UDPReuseaddr(c net.PacketConn) error {
	if c, ok := c.(syscall.Conn); ok {
		rc, err := c.SyscallConn()
		if err != nil {
			return err
		}

		return RawConnReuseport(rc)
	}
	return nil
}
