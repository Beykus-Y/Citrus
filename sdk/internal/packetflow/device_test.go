package packetflow

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"time"
)

func ipv4() []byte {
	p := make([]byte, 20)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	return p
}
func ipv6() []byte {
	p := make([]byte, 40)
	p[0] = 0x60
	return p
}
func frame(p []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...)
}
func TestRawPacketOwnershipAndBatch(t *testing.T) {
	d := New(1500)
	defer d.Close()
	a, b := ipv4(), ipv6()
	in := append(frame(a), frame(b)...)
	if d.PushBatch(in) != 2 {
		t.Fatal("both IP families must be accepted")
	}
	clear(in)
	buf := make([]byte, 1500)
	for _, want := range [][]byte{a, b} {
		n, err := d.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("Read=%d %v", n, err)
		}
		if _, err = d.Write(want); err != nil {
			t.Fatal(err)
		}
	}
	got, err := d.ReadBatch(64)
	if err != nil || !bytes.Equal(got, append(frame(a), frame(b)...)) {
		t.Fatalf("batch=%x %v", got, err)
	}
}

func TestMalformedAndBounded(t *testing.T) {
	d := New(1500)
	defer d.Close()
	bad := append(frame(ipv4()), 0, 50, 0)
	if d.PushBatch(bad) != 0 {
		t.Fatal("partially accepted invalid frame")
	}
	for i := 0; i < Capacity; i++ {
		if d.PushBatch(frame(ipv4())) != 1 {
			t.Fatalf("input dropped at %d", i)
		}
		if _, err := d.Write(ipv6()); err != nil {
			t.Fatal(err)
		}
	}
	if d.PushBatch(frame(ipv4())) != 0 || d.IngressDropped() != 2 {
		t.Fatal("input cap not enforced")
	}
	if _, err := d.Write(ipv6()); !errors.Is(err, ErrFull) || d.EgressDropped() != 1 {
		t.Fatalf("output cap not enforced: %v", err)
	}
}
func TestCloseUnblocksReads(t *testing.T) {
	d := New(1500)
	errs := make(chan error, 2)
	go func() { _, err := d.Read(make([]byte, 1500)); errs <- err }()
	go func() { _, err := d.ReadBatch(1); errs <- err }()
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		select {
		case err := <-errs:
			if !errors.Is(err, os.ErrClosed) {
				t.Fatalf("read returned %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("blocked read after close")
		}
	}
	if d.PushBatch(frame(ipv6())) != 0 {
		t.Fatal("closed device accepted frame")
	}
}
