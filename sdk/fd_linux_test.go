//go:build linux || android

package sdk

import (
	"golang.org/x/sys/unix"
	"testing"
)

func TestBorrowedFDRejectedWithoutClosingOriginal(t *testing.T) {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(p[0])
	defer unix.Close(p[1])
	if dev, err := newFDDevice(int32(p[0])); err == nil {
		dev.Close()
		t.Fatal("pipe accepted as TUN")
	}
	if _, err := unix.FcntlInt(uintptr(p[0]), unix.F_GETFD, 0); err != nil {
		t.Fatal("rejected original fd was closed", err)
	}
}
