// Package packetflow implements a bounded raw IP device for embedding a stack.
// It does not open sockets or modify system network configuration.
package packetflow

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
)

const Capacity = 128
const MaxBatch = 64
const MaxMTU = 4096

var ErrFull = errors.New("packet queue full")

type queue struct {
	mu      sync.Mutex
	ready   *sync.Cond
	closed  bool
	packets [Capacity][]byte
	head    int
	count   int
}

func newQueue() *queue {
	q := &queue{}
	q.ready = sync.NewCond(&q.mu)
	return q
}

func (q *queue) push(p []byte) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return os.ErrClosed
	}
	if q.count == len(q.packets) {
		return ErrFull
	}
	q.packets[(q.head+q.count)%len(q.packets)] = append([]byte(nil), p...)
	q.count++
	q.ready.Signal()
	return nil
}

func (q *queue) pop(wait bool) ([]byte, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for wait && q.count == 0 && !q.closed {
		q.ready.Wait()
	}
	if q.closed {
		return nil, os.ErrClosed
	}
	if q.count == 0 {
		return nil, nil
	}
	p := q.packets[q.head]
	q.packets[q.head] = nil
	q.head = (q.head + 1) % len(q.packets)
	q.count--
	return p, nil
}

func (q *queue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	clear(q.packets[:])
	q.count = 0
	q.ready.Broadcast()
}

// Device implements io.ReadWriteCloser. Each Read or Write corresponds to
// exactly one complete raw IPv4/IPv6 packet (no Darwin 4-byte AF header).
// New must be used; its MTU must match the stack's MTU.
type Device struct {
	mtu                   int
	in, out               *queue
	inDropped, outDropped atomic.Int64
}

func New(mtu int) *Device {
	return &Device{mtu: mtu, in: newQueue(), out: newQueue()}
}

func validPacket(p []byte, mtu int) bool {
	if len(p) == 0 || len(p) > mtu {
		return false
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return false
		}
		hlen := int(p[0]&15) * 4
		return hlen >= 20 && hlen <= len(p) && int(binary.BigEndian.Uint16(p[2:4])) == len(p)
	case 6:
		return len(p) >= 40 && int(binary.BigEndian.Uint16(p[4:6])) == len(p)-40
	}
	return false
}

// PushBatch consumes up to MaxBatch frames: big-endian uint16 packet length,
// then exactly that many IP bytes. It returns the accepted count. Invalid
// framing rejects the batch without side effects. Queue overflow drops newest
// packets; the caller can observe drops instead of blocking the OS callback.
func (d *Device) PushBatch(frames []byte) int32 {
	n := 0
	var packets [MaxBatch][]byte
	for len(frames) > 0 {
		if len(frames) < 2 || n == len(packets) {
			d.inDropped.Add(1)
			return 0
		}
		size := int(binary.BigEndian.Uint16(frames))
		frames = frames[2:]
		if size > len(frames) || !validPacket(frames[:size], d.mtu) {
			d.inDropped.Add(1)
			return 0
		}
		packets[n] = frames[:size]
		n++
		frames = frames[size:]
	}
	var accepted int32
	for _, p := range packets[:n] {
		if err := d.in.push(p); err != nil {
			d.inDropped.Add(1)
			continue
		}
		accepted++
	}
	return accepted
}

// ReadBatch waits for at least one outgoing packet, then drains immediately
// available packets without waiting for a full batch. Close unblocks it.
func (d *Device) ReadBatch(max int32) ([]byte, error) {
	if max <= 0 || max > MaxBatch {
		return nil, errors.New("invalid batch size")
	}
	var out []byte
	for i := int32(0); i < max; i++ {
		p, err := d.out.pop(i == 0)
		if err != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, err
		}
		if p == nil {
			break
		}
		if out == nil {
			out = make([]byte, 0, len(p)+2)
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(p)))
		out = append(out, p...)
	}
	return out, nil
}

func (d *Device) Read(p []byte) (int, error) {
	packet, err := d.in.pop(true)
	if err != nil {
		return 0, err
	}
	if len(p) < len(packet) {
		d.inDropped.Add(1)
		return 0, io.ErrShortBuffer
	}
	return copy(p, packet), nil
}

func (d *Device) Write(p []byte) (int, error) {
	if !validPacket(p, d.mtu) {
		d.outDropped.Add(1)
		return 0, errors.New("invalid outgoing IP packet")
	}
	if err := d.out.push(p); err != nil {
		d.outDropped.Add(1)
		return 0, err
	}
	return len(p), nil
}

func (d *Device) Close() error {
	d.in.close()
	d.out.close()
	return nil
}

func (d *Device) IngressDropped() int64 { return d.inDropped.Load() }
func (d *Device) EgressDropped() int64  { return d.outDropped.Load() }
