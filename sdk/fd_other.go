//go:build !linux && !android

package sdk

import (
	"errors"
	"github.com/metacubex/sing-tun"
)

func newFDDevice(fd int32) (tun.Tun, error) {
	return nil, errors.New("raw TUN descriptors are supported on Linux and Android; use native TUN or iOS packet flow")
}
