//go:build linux

package outbound

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var loopbackNetworks atomic.Uint32

// listenOwnNetwork listens on a loopback /24 that no other test of the process
// used: the library remembers per network that the fake reaches the server, and
// each test has to start without that.
func listenOwnNetwork() (net.Listener, error) {
	n := loopbackNetworks.Add(1)
	return net.Listen("tcp", fmt.Sprintf("127.%d.%d.1:0", 1+(n>>8)%254, n&0xff))
}

// closeServer echoes over TLS.
func closeServer(t *testing.T) (addr net.Addr, accepted *atomic.Int32) {
	t.Helper()
	ln, err := listenOwnNetwork()
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	config := &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}}
	accepted = &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(20 * time.Second))
				tc := tls.Server(c, config)
				_, _ = io.Copy(tc, tc)
			}()
		}
	}()
	return ln.Addr(), accepted
}

// The hop limit reaches every server on loopback, as a fixed TTL does with a
// server a few hops away. The first connections, all opened at once, must work
// like the later ones.
func TestDesyncLinuxFirstConnectionsToCloseServer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		option DesyncOption
	}{
		{"fake", DesyncOption{Fake: &DesyncFakeOption{TTL: 3}}},
		{"split-fake", DesyncOption{Split: "1+s", Fake: &DesyncFakeOption{TTL: 3}}},
		{"fake-sni", DesyncOption{TLSRec: "1+s", Fake: &DesyncFakeOption{TTL: 3, SNI: []string{"decoy.example"}, Randomize: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, accepted := closeServer(t)
			d := newTestDesync(t, tc.option)
			const conns = 30
			for wave := 0; wave < 3; wave++ {
				before := accepted.Load()
				var wg sync.WaitGroup
				for k := 0; k < conns; k++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						if err := echoThroughRelay(d, addr, &tls.Config{InsecureSkipVerify: true, ServerName: "www.youtube.test"}); err != nil {
							t.Errorf("wave %d connection %d: %v", wave, k, err)
						}
					}()
				}
				wg.Wait()
				opened := accepted.Load() - before
				t.Logf("wave %d: %d connections, %d opened", wave, conns, opened)
				assert.LessOrEqual(t, opened, int32(2*conns), "one more connection at most")
				if wave == 0 {
					assert.Greater(t, opened, int32(conns), "the test did not meet the case")
				} else {
					assert.Equal(t, int32(conns), opened, "nothing to repeat")
				}
			}
		})
	}
}

// A certificate that does not verify is the client's error: one connection
// more because of the fake, and none because of the certificate.
func TestDesyncLinuxNoRedialOnCertificateError(t *testing.T) {
	addr, accepted := closeServer(t)
	d := newTestDesync(t, DesyncOption{Fake: &DesyncFakeOption{TTL: 3}})
	for i, opened := range []int32{2, 1, 1} {
		before := accepted.Load()
		err := echoThroughRelay(d, addr, &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "www.youtube.test"})
		var unknown x509.UnknownAuthorityError
		assert.True(t, errors.As(err, &unknown), "%v", err)
		time.Sleep(50 * time.Millisecond)
		assert.Equal(t, opened, accepted.Load()-before, "connection %d", i)
	}
}

func echoThroughRelay(d *Desync, addr net.Addr, config *tls.Config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	remote, err := d.DialContext(ctx, desyncMetadata(addr))
	cancel() // as the tunnel does: it must not end the second dial
	if err != nil {
		return err
	}
	app, inbound := net.Pipe()
	defer app.Close()
	go N.Relay(inbound, remote)
	_ = app.SetDeadline(time.Now().Add(15 * time.Second))
	tc := tls.Client(app, config)
	if err := tc.Handshake(); err != nil {
		return err
	}
	msg := make([]byte, 40000)
	for i := range msg {
		msg[i] = byte(i * 31 >> 2)
	}
	go func() { _, _ = tc.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(tc, got); err != nil {
		return err
	}
	if string(got) != string(msg) {
		return errors.New("the data changed")
	}
	return nil
}

// recordingServer keeps the bytes of every connection, as they arrive.
type recordingServer struct {
	addr     net.Addr
	accepted atomic.Int32
	wg       sync.WaitGroup
	mu       sync.Mutex
	conns    [][]byte
}

// newRecordingServer acknowledges at once, or, with lateAck, after about 40 ms
// as a server further away: the library learns only after the whole hello was
// sent that the fake arrived, not while it holds the fake.
func newRecordingServer(t *testing.T, lateAck bool) *recordingServer {
	t.Helper()
	ln, err := listenOwnNetwork()
	require.NoError(t, err)
	s := &recordingServer{addr: ln.Addr()}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if lateAck {
				raw, err := c.(*net.TCPConn).SyscallConn()
				if err == nil {
					_ = raw.Control(func(fd uintptr) {
						_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_QUICKACK, 0)
					})
				}
			}
			s.accepted.Add(1)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(20 * time.Second))
				b, _ := io.ReadAll(c)
				s.mu.Lock()
				s.conns = append(s.conns, b)
				s.mu.Unlock()
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

// Early data (0-RTT) may be in the same write as the ClientHello. It must
// reach the server once at most, over all connections: a lost first connection
// carries none of it, whether or not the application has read anything.
func TestDesyncLinuxEarlyDataOnce(t *testing.T) {
	hello := captureClientHello(t)
	for _, tc := range []struct {
		name   string
		option DesyncOption
		// surely: an acknowledgement proves the arrival of the fake, so every
		// connection works. With Disorder it may stay unknown.
		surely bool
	}{
		{"fake", DesyncOption{Fake: &DesyncFakeOption{TTL: 3}}, true},
		{"split-fake", DesyncOption{Split: "1+s", Fake: &DesyncFakeOption{TTL: 3}}, true},
		{"disorder-fake", DesyncOption{Split: "1", Disorder: true, Fake: &DesyncFakeOption{TTL: 3}}, false},
	} {
		for _, size := range []int{1, 100, 16000, maxRedialHello} {
			for i, cut := range []int{0, 3, len(hello) - 1, len(hello), 0, 3} {
				lateAck := i >= 4
				t.Run(fmt.Sprintf("%s/%d/%d/%v", tc.name, size, cut, lateAck), func(t *testing.T) {
					const conns = 4 // at once, so that all of them meet the case
					s := newRecordingServer(t, lateAck)
					d := newTestDesync(t, tc.option)
					type result struct {
						mark, stream []byte
						err          error
					}
					results := make([]result, conns)
					var wg sync.WaitGroup
					for k := range results {
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						remote, err := d.DialContext(ctx, desyncMetadata(s.addr))
						cancel()
						require.NoError(t, err)
						require.Eventually(t, func() bool { return int(s.accepted.Load()) > k }, 5*time.Second, time.Millisecond)
						r := &results[k]
						r.mark = []byte(fmt.Sprintf("<early data of %d>", k))
						data := append(append([]byte(nil), r.mark...), make([]byte, size)...)
						data = append([]byte{0x17, 3, 3, byte(len(data) >> 8), byte(len(data))}, data...)
						r.stream = append(append([]byte(nil), hello...), data...)
						wg.Add(1)
						go func() {
							defer wg.Done()
							defer remote.Close()
							for _, p := range [][]byte{r.stream[:cut], r.stream[cut:]} {
								if len(p) == 0 {
									continue
								}
								if _, r.err = remote.Write(p); r.err != nil {
									return
								}
							}
						}()
					}
					wg.Wait()
					// All clients are done. Wait until the server has read every
					// connection to its end, the second ones included.
					last, since := int32(-1), time.Now()
					require.Eventually(t, func() bool {
						s.mu.Lock()
						defer s.mu.Unlock()
						if n := s.accepted.Load(); n != last || int(n) != len(s.conns) {
							last, since = n, time.Now()
						}
						return int(last) >= conns && time.Since(since) > 50*time.Millisecond
					}, 20*time.Second, 5*time.Millisecond)
					s.mu.Lock()
					defer s.mu.Unlock()
					for k, r := range results {
						seen, whole := 0, 0
						for _, b := range s.conns {
							seen += bytes.Count(b, r.mark)
							if bytes.Equal(b, r.stream) {
								whole++
							}
						}
						if r.err != nil {
							assert.Zero(t, seen, "connection %d failed: %v", k, r.err)
						} else {
							assert.Equal(t, 1, seen, "connection %d", k)
						}
						if tc.surely && len(r.stream) <= maxRedialHello {
							assert.NoError(t, r.err, "connection %d", k)
							assert.Equal(t, 1, whole, "connection %d", k)
						}
					}
					if tc.surely && len(hello)+size <= maxRedialHello/2 {
						assert.Greater(t, len(s.conns), conns, "the test did not meet the case")
					}
				})
			}
		}
	}
}
