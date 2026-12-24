//go:build linux

package outbound

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// closeServer echoes over TLS on an address of its own loopback network: the
// library remembers per network that the fake reaches the server, and each
// test has to start without that.
func closeServer(t *testing.T) (addr net.Addr, accepted *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", fmt.Sprintf("127.%d.%d.1:0", 1+rand.Intn(254), rand.Intn(256)))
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
