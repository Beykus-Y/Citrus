package sockopt

import "syscall"

// RawConnReuseport sets SO_REUSEPORT on Linux, where sockets of the same user
// can then share the port. The TProxy replies need it: a reply binds the
// original destination, which can be the port of one of our listeners on an
// address that covers it (DNS on 0.0.0.0:53, a client asking 8.8.8.8:53).
// Elsewhere it does nothing, as there is no TProxy.
func RawConnReuseport(rc syscall.RawConn) (err error) {
	var innerErr error
	err = rc.Control(func(fd uintptr) {
		innerErr = reuseportControl(fd)
	})

	if innerErr != nil {
		err = innerErr
	}
	return
}
