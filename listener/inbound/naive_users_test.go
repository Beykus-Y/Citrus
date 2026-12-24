//go:build !no_naive

package inbound_test

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const naiveTestSNI = "proxy.example"

// naiveTestCertificate reissues the shared test certificate with a DNS name,
// which Naive verifies even with a custom CA.
func naiveTestCertificate(t *testing.T) string {
	cert, err := x509.ParseCertificate(tlsConfigCert.Certificate[0])
	require.NoError(t, err)
	cert.DNSNames = []string{naiveTestSNI}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, cert.PublicKey, tlsConfigCert.PrivateKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func init() {
	// http is HTTP/1.1, https is HTTP/2 and quic is HTTP/3.
	moreRuntimeUsersProtos = append(moreRuntimeUsersProtos, func() []runtimeUsersProto {
		return []runtimeUsersProto{naiveRuntimeUsers("naive-h1", "http"), naiveRuntimeUsers("naive-h2", "https"), naiveRuntimeUsers("naive-h3", "quic")}
	})
}

func naiveRuntimeUsers(name, protocol string) runtimeUsersProto {
	var certificate string
	return runtimeUsersProto{
		name: name,
		newUser: func(name string) C.InboundUser {
			return C.InboundUser{Name: name, Secret: utils.NewUUIDV4().String()}
		},
		newIn: func(t *testing.T, name string, users []C.InboundUser) C.InboundListener {
			options := &inbound.NaiveOption{BaseOption: inbound.BaseOption{NameStr: name, Listen: "127.0.0.1", Port: "0"}}
			for _, u := range users {
				options.Users = append(options.Users, inbound.AuthUser{Username: u.Name, Password: u.Secret})
			}
			if protocol == "http" {
				options.AllowInsecure = true
			} else {
				certificate = naiveTestCertificate(t)
				options.Certificate, options.PrivateKey = certificate, tlsPrivateKey
			}
			if protocol == "quic" {
				options.Network = []string{"udp"}
			}
			in, err := inbound.NewNaive(options)
			require.NoError(t, err)
			return in
		},
		newOut: func(t *testing.T, addr netip.AddrPort, user C.InboundUser) C.ProxyAdapter {
			options := outbound.NaiveOption{BasicOption: testBasic, Name: "out", Server: addr.Addr().String(), Port: int(addr.Port()),
				UserName: user.Name, Password: user.Secret, Protocol: protocol, UDP: true, UDPOverTCP: true}
			if protocol != "http" {
				options.SNI, options.CA = naiveTestSNI, certificate
			}
			out, err := outbound.NewNaive(options)
			require.NoError(t, err)
			return out
		},
	}
}

// writingTunnel sends to the clients until that fails, once they have sent
// something: the client refuses an HTTP/1.1 tunnel, as Chromium does, when data
// arrives in one read with the response to CONNECT.
type writingTunnel struct {
	C.Tunnel
	started, ended chan struct{}
}

func (w writingTunnel) HandleTCPConn(conn net.Conn, _ *C.Metadata) {
	defer close(w.ended)
	defer conn.Close()
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		return
	}
	close(w.started)
	for {
		if _, err := conn.Write(make([]byte, 64<<10)); err != nil {
			return
		}
	}
}

// TestNaiveRemovedUserNotReading removes a user whose client does not read:
// the server waits for the flow control of the stream then, and the tunnel
// must end all the same.
func TestNaiveRemovedUserNotReading(t *testing.T) {
	for _, protocol := range []string{"http", "https", "quic"} {
		t.Run(protocol, func(t *testing.T) {
			p := naiveRuntimeUsers("naive", protocol)
			alice := p.newUser("alice")
			in := p.newIn(t, "naive-not-reading", []C.InboundUser{alice}).(*inbound.Naive)
			tunnel := writingTunnel{started: make(chan struct{}), ended: make(chan struct{})}
			require.NoError(t, in.Listen(tunnel))
			defer in.Close()
			out := p.newOut(t, netip.MustParseAddrPort(in.Address()), alice)
			defer out.Close()
			conn, err := out.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, DstIP: remoteAddr, DstPort: 80})
			require.NoError(t, err)
			defer conn.Close()
			_, _ = conn.Write([]byte("x")) // the request and the tunnel wait for the first bytes
			select {
			case <-tunnel.started:
			case <-time.After(10 * time.Second):
				t.Fatal("the tunnel does not start")
			}
			time.Sleep(500 * time.Millisecond) // the windows fill
			select {
			case <-tunnel.ended:
				t.Fatal("the tunnel ended early")
			default:
			}

			require.NoError(t, in.SetUsers(nil))
			select {
			case <-tunnel.ended:
			case <-time.After(10 * time.Second):
				t.Fatal("the tunnel of the removed user is still open")
			}
		})
	}
}

func TestNaiveRuntimeUsersErrors(t *testing.T) {
	setupRuntimeTunnel()
	p := naiveRuntimeUsers("naive-h1", "http")
	const name = "runtime-users-naive-errors"
	alice := p.newUser("alice")
	in := p.newIn(t, name, []C.InboundUser{alice}).(*inbound.Naive)
	assert.ErrorIs(t, in.SetUsers(nil), C.ErrInboundUsersUnsupported, "it does not listen yet")
	assert.Equal(t, []C.InboundUser{alice}, in.Users(), "the users of the configuration")
	startRuntimeInbound(t, in)
	for _, users := range [][]C.InboundUser{
		{{Name: "", Secret: "x"}},
		{{Name: "a:b", Secret: "x"}},
		{{Name: "a", Secret: ""}},
		{{Name: "a", Secret: "x"}, {Name: "a", Secret: "y"}},
		{{Name: "a", Secret: "x", Flow: "f"}},
	} {
		assert.ErrorIs(t, listener.SetInboundUsers(name, users), C.ErrInvalidInboundUser, "%v", users)
	}
	assert.Equal(t, []C.InboundUser{alice}, in.Users(), "a failed update changes nothing")

	same := in.Config().(*inbound.NaiveOption)
	other := *same
	other.Users = inbound.AuthUsers{{Username: "bob", Password: "x"}}
	assert.True(t, in.SameExceptUsers(&other))
	other.FallbackPage = "page.html"
	assert.False(t, in.SameExceptUsers(&other), "more than the users changed")
	other = *same
	other.Users = nil
	assert.False(t, in.SameExceptUsers(&other), "no users is a configuration error")
}
