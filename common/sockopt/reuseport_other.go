//go:build !linux

package sockopt

func reuseportControl(fd uintptr) error { return nil }
