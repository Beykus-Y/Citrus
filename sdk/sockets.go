package sdk

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/socks"
)

// Blocking receives belong to their original socket even if a new route set
// is installed before the read returns. Rebind the same address only after
// invalidating old intake. The CLI has no registration or registry.
type udpSocket struct {
	mu     sync.Mutex
	addr   string
	pc     net.PacketConn
	ended  *atomic.Bool
	closed bool
	base   C.Tunnel
	open   func(string) (net.PacketConn, error)
	serve  func(net.PacketConn, C.Tunnel, func() bool)
}

var sockets sync.Map

func installUDP() {
	socks.SetPacketListenerHook(func(pc net.PacketConn, t C.Tunnel, open func(string) (net.PacketConn, error), serve func(net.PacketConn, C.Tunnel, func() bool)) io.Closer {
		s := &udpSocket{addr: pc.LocalAddr().String(), base: t, open: open, serve: serve}
		s.mu.Lock()
		s.start(pc)
		sockets.Store(s, struct{}{})
		s.mu.Unlock()
		return s
	})
}
func (s *udpSocket) start(pc net.PacketConn) {
	s.pc = pc
	s.ended = &atomic.Bool{}
	dest := s.base
	if proxy, ok := dest.(interface{ BindUDPIngress() C.Tunnel }); ok {
		dest = proxy.BindUDPIngress()
	}
	s.serve(pc, dest, s.ended.Load)
}
func (s *udpSocket) pause() error {
	if s.pc == nil {
		return nil
	}
	s.ended.Store(true)
	err := s.pc.Close()
	s.pc = nil
	return err
}
func (s *udpSocket) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sockets.Delete(s)
	s.closed = true
	return s.pause()
}
func pauseUDP() {
	sockets.Range(func(k, v any) bool { s := k.(*udpSocket); s.mu.Lock(); _ = s.pause(); s.mu.Unlock(); return true })
}
func resumeUDP() error {
	var errs []error
	sockets.Range(func(k, v any) bool {
		s := k.(*udpSocket)
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.closed && s.pc == nil {
			pc, err := s.open(s.addr)
			if err != nil {
				errs = append(errs, err)
			} else {
				s.start(pc)
			}
		}
		return true
	})
	return errors.Join(errs...)
}
