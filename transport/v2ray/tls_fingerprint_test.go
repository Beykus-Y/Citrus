package v2ray

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	tlsC "github.com/metacubex/mihomo/component/tls"

	utls "github.com/metacubex/utls"
)

// Adapted from Sloth Clash core patch 0041 (Nemu-x/SlothClash@640eb4d7), itself
// from ClashFest core patch 0032 and Rerowros/veles.

// sentHello runs StreamTLSConn over a pipe and returns the ClientHello it sent,
// or the dial error when it sent none.
func sentHello(t *testing.T, fingerprint string, reality bool) (*utls.PubClientHelloMsg, error) {
	t.Helper()
	cfg := &TLSConfig{Host: "www.example.com", ClientFingerprint: fingerprint, SkipCertVerify: true}
	if reality {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Reality = &tlsC.RealityConfig{PublicKey: key.PublicKey()}
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = client.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)
	dialErr := make(chan error, 1)
	go func() {
		_, err := StreamTLSConn(context.Background(), client, cfg)
		_ = client.Close()
		dialErr <- err
	}()
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		return nil, <-dialErr
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:5]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	_ = server.Close()
	<-dialErr
	hello := utls.UnmarshalClientHello(body)
	if hello == nil {
		t.Fatal("not a ClientHello")
	}
	return hello, nil
}

func mustSendHello(t *testing.T, fingerprint string, reality bool) *utls.PubClientHelloMsg {
	t.Helper()
	hello, err := sentHello(t, fingerprint, reality)
	if err != nil {
		t.Fatalf("client-fingerprint %q, REALITY %v: %v", fingerprint, reality, err)
	}
	return hello
}

// withoutGREASE drops the GREASE values, which differ from hello to hello.
func withoutGREASE[T ~uint16](values []T) []T {
	return slices.DeleteFunc(slices.Clone(values), func(v T) bool { return v&0x0f0f == 0x0a0a && v&0xff == v>>8 })
}

func sameParrot(a, b *utls.PubClientHelloMsg) bool {
	return slices.Equal(withoutGREASE(a.CipherSuites), withoutGREASE(b.CipherSuites)) &&
		slices.Equal(withoutGREASE(a.SupportedCurves), withoutGREASE(b.SupportedCurves)) &&
		slices.Equal(a.AlpnProtocols, b.AlpnProtocols) &&
		len(a.SupportedSignatureAlgorithms) == len(b.SupportedSignatureAlgorithms)
}

func TestRealityWithoutFingerprintSendsChrome(t *testing.T) {
	old := tlsC.GetFingerprintPolicy()
	t.Cleanup(func() { tlsC.SetFingerprintPolicy(old) })
	for policy, pinned := range map[tlsC.FingerprintPolicy]string{
		tlsC.FingerprintPolicyModern:        "chrome155",
		tlsC.FingerprintPolicyCompatibility: "chrome133",
	} {
		tlsC.SetFingerprintPolicy(policy)
		hello := mustSendHello(t, "", true)
		if len(hello.SessionId) != 32 || !sameParrot(hello, mustSendHello(t, pinned, true)) {
			t.Errorf("%v: REALITY without client-fingerprint does not send %s", policy, pinned)
		}
	}
}

// A name that means "no uTLS" is an explicit choice REALITY can't follow, and so is a typo.
func TestRealityWithoutUTLSFails(t *testing.T) {
	for _, name := range []string{"none", "unsafe", "HelloGolang", "chorme"} {
		if _, err := sentHello(t, name, true); err == nil {
			t.Errorf("REALITY with client-fingerprint %q sent a hello", name)
		}
	}
}

// Plain TLS without client-fingerprint keeps the hello of Go's crypto/tls.
func TestTLSWithoutFingerprintIsUnchanged(t *testing.T) {
	hello := mustSendHello(t, "", false)
	if !sameParrot(hello, mustSendHello(t, "none", false)) || sameParrot(hello, mustSendHello(t, "chrome", false)) {
		t.Errorf("TLS without client-fingerprint changed its hello: %x", hello.CipherSuites)
	}
}
