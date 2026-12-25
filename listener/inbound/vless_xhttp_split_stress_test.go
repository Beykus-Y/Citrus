package inbound_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/stretchr/testify/require"
)

// xhttpStressEnv is how long each case of the split stress test repeats its batch, as a
// Go duration ("5m"). Unset, a case runs a fixed number of batches, for CI.
const xhttpStressEnv = "XHTTP_STRESS_TIME"

// Many connections at once over XHTTP with separate upload and download requests, each on
// connections of its own and on shared ones. Run with -race it covers the TLS, HTTP/2 and
// XHTTP buffers of both ends; every payload is random and compared by hash after the round
// trip, so bytes that reach another connection fail it without the race detector too.
func TestInboundVless_XHTTP_SplitStress(t *testing.T) {
	batches, conns := 8, 24
	if testing.Short() {
		batches, conns = 1, 8
	}
	var duration time.Duration
	if v := os.Getenv(xhttpStressEnv); v != "" {
		var err error
		duration, err = time.ParseDuration(v)
		require.NoError(t, err)
	}

	for _, mode := range []string{"stream-up", "packet-up"} {
		for _, reuse := range []bool{false, true} {
			name := mode + "/single"
			if reuse {
				name = mode + "/reuse"
			}
			t.Run(name, func(t *testing.T) {
				out := newXHTTPSplitEcho(t, mode, reuse)
				end := time.Now().Add(duration)
				for batch := 0; batch < batches || time.Now().Before(end); batch++ {
					var wg sync.WaitGroup
					for i := 0; i < conns; i++ {
						seed := int64(batch*conns + i)
						wg.Add(1)
						go func() {
							defer wg.Done()
							if err := xhttpEchoRoundTrip(out, seed); err != nil {
								t.Errorf("connection %d: %v", seed, err)
							}
						}()
					}
					wg.Wait()
					if t.Failed() {
						return
					}
				}
			})
		}
	}
}

// newXHTTPSplitEcho returns an outbound to an inbound that sends back what it receives.
func newXHTTPSplitEcho(t *testing.T, mode string, reuse bool) *outbound.Vless {
	t.Helper()
	tunnel := NewHttpTestTunnel()
	t.Cleanup(func() { _ = tunnel.Close() })
	tunnel.HandleTCPConnFn = func(conn net.Conn, _ *C.Metadata) {
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}

	in, err := inbound.NewVless(&inbound.VlessOption{
		BaseOption:  inbound.BaseOption{NameStr: "vless_inbound", Listen: "127.0.0.1", Port: "0"},
		Users:       []inbound.VlessUser{{Username: "test", UUID: userUUID}},
		Certificate: tlsCertificate,
		PrivateKey:  tlsPrivateKey,
		XHTTPConfig: inbound.XHTTPConfig{Path: "/vless-xhttp", Host: "example.com", Mode: mode},
	})
	require.NoError(t, err)
	require.NoError(t, in.Listen(tunnel))
	t.Cleanup(func() { _ = in.Close() })
	addr, err := netip.ParseAddrPort(in.Address())
	require.NoError(t, err)

	option := outbound.VlessOption{
		Name:              "vless_outbound",
		Server:            addr.Addr().String(),
		Port:              int(addr.Port()),
		UUID:              userUUID,
		TLS:               true,
		Fingerprint:       tlsFingerprint,
		ServerName:        "example.org",
		ClientFingerprint: "chrome",
		Network:           "xhttp",
		XHTTPOpts: outbound.XHTTPOptions{
			Path:             "/vless-xhttp",
			Host:             "example.com",
			Mode:             mode,
			DownloadSettings: &outbound.XHTTPDownloadSettings{},
		},
	}
	if reuse {
		option = withXHTTPReuse(option)
	}
	option.DialerForAPI = tunnel.NewDialer()
	option.TunnelForAPI = tunnel
	out, err := outbound.NewVless(option)
	require.NoError(t, err)
	t.Cleanup(func() { _ = out.Close() })
	return out
}

// xhttpEchoRoundTrip writes a payload made from seed in pieces of uneven size, reads it back
// meanwhile and compares the hashes.
func xhttpEchoRoundTrip(out C.ProxyAdapter, seed int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	conn, err := out.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: remoteAddr, DstPort: 80})
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))

	rnd := rand.New(rand.NewSource(seed))
	payload := make([]byte, 64<<10+rnd.Intn(64<<10))
	rnd.Read(payload)
	size, want := int64(len(payload)), sha256.Sum256(payload)

	writeErr := make(chan error, 1)
	go func() {
		// Each piece goes out in one buffer that is overwritten for the next: Write must
		// not keep it.
		buf := make([]byte, 20<<10)
		for len(payload) > 0 {
			n := copy(buf[:1+rnd.Intn(len(buf))], payload)
			if _, err := conn.Write(buf[:n]); err != nil {
				writeErr <- err
				return
			}
			payload = payload[n:]
		}
		writeErr <- nil
	}()

	hash := sha256.New()
	_, readErr := io.CopyN(hash, conn, size)
	if readErr != nil {
		_ = conn.Close() // ends a blocked Write
	}
	if err := errors.Join(readErr, <-writeErr); err != nil {
		return err
	}
	if [sha256.Size]byte(hash.Sum(nil)) != want {
		return errors.New("the payload came back changed")
	}
	return nil
}
