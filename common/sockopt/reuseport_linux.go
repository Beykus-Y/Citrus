package sockopt

import "golang.org/x/sys/unix"

func reuseportControl(fd uintptr) error {
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
}
