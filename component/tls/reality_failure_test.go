package tls

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
)

// realityProbe is a server that records the ClientHello of every connection and then lets answer
// handle it.
type realityProbe struct {
	addr   string
	mu     sync.Mutex
	hellos []*utls.PubClientHelloMsg
}

func newRealityProbe(t *testing.T, answer func(conn net.Conn, record []byte)) *realityProbe {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	probe := &realityProbe{addr: listener.Addr().String()}
	var wg sync.WaitGroup
	t.Cleanup(func() { listener.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				record := make([]byte, 5)
				if _, err := io.ReadFull(conn, record); err != nil {
					return
				}
				record = append(record, make([]byte, binary.BigEndian.Uint16(record[3:]))...)
				if _, err := io.ReadFull(conn, record[5:]); err != nil {
					return
				}
				probe.mu.Lock()
				probe.hellos = append(probe.hellos, utls.UnmarshalClientHello(record[5:]))
				probe.mu.Unlock()
				answer(conn, record)
			})
		}
	})
	return probe
}

func (p *realityProbe) dial(t *testing.T, ctx context.Context, fingerprint UClientHelloID, config *RealityConfig) error {
	t.Helper()
	conn, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = GetRealityConn(ctx, conn, fingerprint, "example.com", config)
	return err
}

func newTestRealityConfig(t *testing.T) *RealityConfig {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &RealityConfig{PublicKey: key.PublicKey()}
}

// relayTo hands the connection to the target, as a REALITY server does with a client it refuses.
func relayTo(target string) func(net.Conn, []byte) {
	return func(conn net.Conn, record []byte) {
		upstream, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer upstream.Close()
		_, _ = upstream.Write(record)
		go func() {
			_, _ = io.Copy(upstream, conn)
			upstream.Close()
		}()
		_, _ = io.Copy(conn, upstream)
	}
}

// The key shares are the config's choice. No failure, neither the target's certificate nor silence,
// makes this handshake or a later one use others: an attacker could cause both.
func TestRealityFailureNeverChangesKeyShares(t *testing.T) {
	target := newTestTLSTarget(t, "example.com")
	for name, answer := range map[string]func(net.Conn, []byte){
		"target certificate": relayTo(target),
		"closed":             func(net.Conn, []byte) {},
		"not TLS":            func(conn net.Conn, _ []byte) { _, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) },
	} {
		for _, disable := range []bool{false, true} {
			probe := newRealityProbe(t, answer)
			config := newTestRealityConfig(t)
			config.DisableX25519MLKEM768 = disable
			const dials = 5 // more than the three after which Sloth Clash tries the other key share
			for range dials {
				if err := probe.dial(t, context.Background(), utls.HelloChrome_Auto, config); err == nil {
					t.Fatalf("%s: the handshake succeeded", name)
				}
			}
			probe.mu.Lock()
			if len(probe.hellos) != dials {
				t.Errorf("%s: %d hellos for %d dials", name, len(probe.hellos), dials)
			}
			for i, hello := range probe.hellos {
				if checkRealityKeyShares(hello.KeyShares) == disable {
					t.Errorf("%s, X25519MLKEM768 off %v: hello %d changed its key shares", name, disable, i)
				}
			}
			probe.mu.Unlock()
		}
	}
}

func TestRealityFailureSaysWhatToCheck(t *testing.T) {
	probe := newRealityProbe(t, relayTo(newTestTLSTarget(t, "example.com")))
	config := newTestRealityConfig(t)
	err := probe.dial(t, context.Background(), utls.HelloChrome_Auto, config)
	var unknownAuthority x509.UnknownAuthorityError
	if err == nil || !errors.As(err, &unknownAuthority) || !strings.Contains(err.Error(), "REALITY authentication failed") || !strings.Contains(err.Error(), "older than Xray v25.5.16") {
		t.Errorf("X25519MLKEM768 on: %v", err)
	}
	config.DisableX25519MLKEM768 = true
	if err = probe.dial(t, context.Background(), utls.HelloChrome_Auto, config); err == nil || !strings.Contains(err.Error(), "Xray v26.9.8+ refuses") {
		t.Errorf("X25519MLKEM768 off: %v", err)
	}

	// a connection that dies before the certificate says nothing about the config
	probe = newRealityProbe(t, func(net.Conn, []byte) {})
	if err = probe.dial(t, context.Background(), utls.HelloChrome_Auto, config); err == nil || strings.Contains(err.Error(), "authentication") {
		t.Errorf("closed connection: %v", err)
	}
}

func TestRealityHandshakeCancel(t *testing.T) {
	probe := newRealityProbe(t, func(conn net.Conn, _ []byte) { _, _ = io.Copy(io.Discard, conn) })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := probe.dial(t, ctx, utls.HelloChrome_Auto, newTestRealityConfig(t))
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Errorf("silent server: %v after %v", err, time.Since(start))
	}
}

// mlkem-client-fingerprint is for the hello with X25519MLKEM768 only.
func TestRealityMLKEMFingerprint(t *testing.T) {
	const recordSizeLimit = 0x001c // Firefox sends it, Chrome and iOS 14 don't
	probe := newRealityProbe(t, func(net.Conn, []byte) {})
	for _, tt := range []struct {
		name            string
		mlkem           string
		disable         bool
		hybrid, firefox bool
	}{
		{"set", "firefox", false, true, true},
		{"set, X25519MLKEM768 off", "firefox", true, false, false},
		{"unset", "", false, true, false}, // iOS 14 goes out as chrome
	} {
		config := newTestRealityConfig(t)
		config.MLKEMFingerprint, config.DisableX25519MLKEM768 = tt.mlkem, tt.disable
		_ = probe.dial(t, context.Background(), utls.HelloIOS_14, config)
		probe.mu.Lock()
		hello := probe.hellos[len(probe.hellos)-1]
		probe.mu.Unlock()
		_, _, extensions := clientHelloParts(t, hello.Raw)
		if _, firefox := extensions[recordSizeLimit]; firefox != tt.firefox || checkRealityKeyShares(hello.KeyShares) != tt.hybrid {
			t.Errorf("%s: Firefox %v, X25519MLKEM768 %v", tt.name, firefox, checkRealityKeyShares(hello.KeyShares))
		}
	}
}
