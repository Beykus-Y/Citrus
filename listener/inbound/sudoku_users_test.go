package inbound_test

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sudokuPrivateKeys holds the private key of each credential newSudokuUser
// made: the server and the API know the credential, the client the key.
var sudokuPrivateKeys sync.Map

func newSudokuUser(name string) C.InboundUser {
	key, _ := session.GenerateKey()
	credential, _ := session.Credential(key)
	sudokuPrivateKeys.Store(credential, key)
	return C.InboundUser{Name: name, Secret: credential}
}

func sudokuRuntimeUsers(name, inMode, outMode string, httpMask bool) runtimeUsersProto {
	return runtimeUsersProto{
		name:    name,
		newUser: newSudokuUser,
		newIn: func(t *testing.T, name string, users []C.InboundUser) C.InboundListener {
			options := &inbound.SudokuOption{BaseOption: inbound.BaseOption{NameStr: name, Listen: "127.0.0.1", Port: "0"}, Key: sudokuV2ServerKey, UDPMode: inMode}
			for _, u := range users {
				options.Users = append(options.Users, inbound.SudokuUser{Key: u.Secret, Alias: u.Name})
			}
			if httpMask {
				options.HTTPMaskOptions = &inbound.SudokuHTTPMaskOptions{}
			}
			in, err := inbound.NewSudoku(options)
			require.NoError(t, err)
			return in
		},
		newOut: func(t *testing.T, addr netip.AddrPort, user C.InboundUser) C.ProxyAdapter {
			key, ok := sudokuPrivateKeys.Load(user.Secret)
			require.True(t, ok)
			options := outbound.SudokuOption{BasicOption: testBasic, Name: "out", Server: addr.Addr().String(), Port: int(addr.Port()),
				Key: key.(string), ServerKey: sudokuV2ServerPub, UDPMode: outMode}
			if httpMask {
				options.HTTPMaskOptions = &outbound.SudokuHTTPMaskOptions{Host: "example.com"}
			}
			out, err := outbound.NewSudoku(options)
			require.NoError(t, err)
			return out
		},
	}
}

func init() {
	moreRuntimeUsersProtos = append(moreRuntimeUsersProtos, func() []runtimeUsersProto {
		return []runtimeUsersProto{
			sudokuRuntimeUsers("sudoku", "off", "off", false),
			sudokuRuntimeUsers("sudoku-native-udp", "force", "force", false),
			sudokuRuntimeUsers("sudoku-httpmask", "off", "off", true),
		}
	})
}

// runtimeProto returns the protocol name of runtimeUsersProtos.
func runtimeProto(t *testing.T, name string) runtimeUsersProto {
	for _, p := range runtimeUsersProtos() {
		if p.name == name {
			return p
		}
	}
	t.Skipf("%s is not built", name)
	return runtimeUsersProto{}
}

// TestNaiveSudokuUserStats checks the traffic counters of the users of Naive
// and Sudoku: the bytes go to the user that sent them, a user added at
// runtime included, removing a user retires the counter and adding the user
// back revives it.
func TestNaiveSudokuUserStats(t *testing.T) {
	setupRuntimeTunnel()
	server := startSizedServer(t)
	for _, proto := range []string{"naive-h2", "naive-h3", "sudoku", "sudoku-native-udp"} {
		t.Run(proto, func(t *testing.T) {
			p := runtimeProto(t, proto)
			name := "runtime-users-counters-" + proto
			alice, bob := p.newUser("alice"), p.newUser("bob")
			in := p.newIn(t, name, []C.InboundUser{alice})
			addr := startRuntimeInbound(t, in)
			require.NoError(t, listener.AddInboundUser(name, bob))
			assert.ElementsMatch(t, []string{"alice", "bob"}, in.(C.InboundUserLister).InboundUsers())

			const hdr = 8
			run := func(user C.InboundUser, up, down int) {
				out := p.newOut(t, addr, user)
				defer out.Close()
				require.NoError(t, transfer(out, server, up, down), user.Name)
			}
			run(alice, 100_000, 300_000)
			run(bob, 50_000, 20_000)
			users := statistic.DefaultManager.Users()
			for user, w := range map[string][2]int64{"alice": {100_000 + hdr, 300_000}, "bob": {50_000 + hdr, 20_000}} {
				key := statistic.UserKey{Inbound: name, User: user}
				assert.Eventually(t, func() bool {
					s, ok := users.Get(key)
					return ok && s.Conns == 0 && s.Up == w[0] && s.Down == w[1]
				}, 10*time.Second, 20*time.Millisecond, user)
			}

			key := statistic.UserKey{Inbound: name, User: "bob"}
			sweep := func() bool {
				users.DrainFunc(func(k statistic.UserKey) bool { return k == key })
				users.Sweep()
				_, ok := users.Get(key)
				return ok
			}
			require.NoError(t, listener.RemoveInboundUser(name, "bob"))
			assert.False(t, sweep(), "the counter of a removed user is retired")
			require.NoError(t, listener.AddInboundUser(name, bob))
			run(bob, 10, 10)
			assert.True(t, sweep(), "the counter of a user added back is kept")
		})
	}
}

// TestNaiveSudokuRemovedUserUDP checks that the UDP associations of a
// removed user end and that those of the others go on.
func TestNaiveSudokuRemovedUserUDP(t *testing.T) {
	setupRuntimeTunnel()
	echo := startUDPEcho(t)
	// udp-mode on: UDP is a QUIC stream of its own session, next to TCP
	sudokuBoth := sudokuRuntimeUsers("sudoku-both", "on", "on", false)
	for _, proto := range []string{"naive-h2", "sudoku", "sudoku-both"} {
		t.Run(proto, func(t *testing.T) {
			p := sudokuBoth
			if proto != p.name {
				p = runtimeProto(t, proto)
			}
			name := "runtime-users-udp-" + proto
			alice, bob := p.newUser("alice"), p.newUser("bob")
			addr := startRuntimeInbound(t, p.newIn(t, name, []C.InboundUser{alice, bob}))
			open := func(user C.InboundUser) net.PacketConn {
				out := p.newOut(t, addr, user)
				t.Cleanup(func() { _ = out.Close() })
				pc, err := udpRoundTrip(out, echo, 10*time.Second, time.Second)
				require.NoError(t, err, user.Name)
				t.Cleanup(func() { _ = pc.Close() })
				return pc
			}
			alicePC, bobPC := open(alice), open(bob)
			require.NoError(t, listener.RemoveInboundUser(name, "alice"))

			echoes := func(pc net.PacketConn, wait time.Duration) bool {
				for end := time.Now().Add(wait); time.Now().Before(end); {
					if _, err := pc.WriteTo([]byte("again"), net.UDPAddrFromAddrPort(echo)); err != nil {
						return false
					}
					_ = pc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
					if _, _, err := pc.ReadFrom(make([]byte, 64)); err == nil {
						return true
					}
				}
				return false
			}
			assert.False(t, echoes(alicePC, 2*time.Second), "alice's association is closed")
			assert.True(t, echoes(bobPC, 10*time.Second), "bob's goes on")
			n := 0
			statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
				if md := c.Info().Metadata; md.InName == name && md.InUser == "alice" {
					n++
				}
				return true
			})
			assert.Zero(t, n, "no tracker of alice is left")
		})
	}
}

// TestSudokuRuntimeUsersIdentity covers what a Sudoku user is: a credential
// under an alias, or under its UID without one.
func TestSudokuRuntimeUsersIdentity(t *testing.T) {
	setupRuntimeTunnel()
	echo := startEchoServer(t)
	p := sudokuRuntimeUsers("sudoku", "off", "off", false)
	const name = "runtime-users-sudoku-identity"
	alice, unnamed := newSudokuUser("alice"), newSudokuUser("")
	in := p.newIn(t, name, []C.InboundUser{alice, unnamed})
	uid, err := session.CredentialUID(unnamed.Secret)
	require.NoError(t, err)
	unnamed.Name = hex.EncodeToString(uid[:])
	assert.Equal(t, []C.InboundUser{alice, unnamed}, in.(*inbound.Sudoku).Users(), "before it listens")
	addr := startRuntimeInbound(t, in)
	users, err := listener.InboundUsers(name)
	require.NoError(t, err)
	assert.Equal(t, []C.InboundUser{alice, unnamed}, users)

	aliceConn, err := echoSession(p.newOut(t, addr, alice), echo)
	require.NoError(t, err)
	defer aliceConn.Close()
	unnamedConn, err := echoSession(p.newOut(t, addr, unnamed), echo)
	require.NoError(t, err)
	defer unnamedConn.Close()

	// Setting back the users as they are listed changes nothing.
	require.NoError(t, listener.SetInboundUsers(name, users))
	require.NoError(t, ping(aliceConn))
	require.NoError(t, ping(unnamedConn))

	// Another alias is another user: the sessions counted for the old one end.
	renamed := C.InboundUser{Name: "alicia", Secret: alice.Secret}
	require.NoError(t, listener.SetInboundUsers(name, []C.InboundUser{renamed, unnamed}))
	assert.True(t, failsSoon(aliceConn), "the session under the old alias is closed")
	require.NoError(t, ping(unnamedConn))
	conn, err := echoSession(p.newOut(t, addr, renamed), echo)
	require.NoError(t, err)
	defer conn.Close()
	found := false
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		md := c.Info().Metadata
		assert.False(t, md.InName == name && md.InUser == "alice")
		found = found || md.InName == name && md.InUser == "alicia"
		return true
	})
	assert.True(t, found, "the new session is alicia's")

	bob := newSudokuUser("bob")
	for _, users := range [][]C.InboundUser{
		{{Name: "", Secret: bob.Secret}},
		{{Name: "bob", Secret: ""}},
		{{Name: "bob", Secret: "not a credential"}},
		{{Name: "bob", Secret: sudokuV2UserKey}}, // the private key
		{bob, {Name: "bob", Secret: alice.Secret}},
		{bob, {Name: "bob2", Secret: bob.Secret}},
		{{Name: "bob", Secret: bob.Secret, Flow: "f"}},
	} {
		assert.ErrorIs(t, listener.SetInboundUsers(name, users), C.ErrInvalidInboundUser, "%v", users)
	}
	users, err = listener.InboundUsers(name)
	require.NoError(t, err)
	assert.Equal(t, []C.InboundUser{renamed, unnamed}, users, "a failed update changes nothing")
	require.NoError(t, ping(conn))
}

// TestSudokuV1HasNoUsers: version 1 has one key, which is no user's.
func TestSudokuV1HasNoUsers(t *testing.T) {
	setupRuntimeTunnel()
	in, err := inbound.NewSudoku(&inbound.SudokuOption{BaseOption: inbound.BaseOption{NameStr: "runtime-users-sudoku-v1", Listen: "127.0.0.1", Port: "0"}, Key: "k"})
	require.NoError(t, err)
	startRuntimeInbound(t, in)
	users, err := listener.InboundUsers(in.Name())
	require.NoError(t, err)
	assert.Empty(t, users)
	err = listener.AddInboundUser(in.Name(), newSudokuUser("alice"))
	assert.ErrorIs(t, err, C.ErrInboundUsersUnsupported)
	assert.ErrorContains(t, err, "version 1")
	v2 := *in.Config().(*inbound.SudokuOption)
	v2.Users = []inbound.SudokuUser{{Key: sudokuV2Credential}}
	assert.False(t, in.SameExceptUsers(&v2), "users select the other version")
}

// TestSudokuRuntimeUsersSeveralAddresses: an inbound with several addresses
// has a server on each, and they change together.
func TestSudokuRuntimeUsersSeveralAddresses(t *testing.T) {
	setupRuntimeTunnel()
	echo := startEchoServer(t)
	p := sudokuRuntimeUsers("sudoku", "off", "off", false)
	alice, bob := newSudokuUser("alice"), newSudokuUser("bob")
	options := &inbound.SudokuOption{
		BaseOption: inbound.BaseOption{NameStr: "runtime-users-sudoku-addresses", Listen: "127.0.0.1", Port: "0"},
		Key:        sudokuV2ServerKey, UDPMode: "off",
		Users: []inbound.SudokuUser{{Key: alice.Secret, Alias: "alice"}},
	}
	free := make([]string, 2)
	for i := range free {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		free[i] = fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
		defer ln.Close()
		_ = ln.Close()
	}
	options.Port = free[0] + "," + free[1]
	in, err := inbound.NewSudoku(options)
	require.NoError(t, err)
	startRuntimeInbound(t, in)
	addrs := splitAddrs(in.Address())
	require.Len(t, addrs, 2)
	var conns []net.Conn
	for _, a := range addrs {
		conn, err := echoSession(p.newOut(t, netip.MustParseAddrPort(a), alice), echo)
		require.NoError(t, err)
		defer conn.Close()
		conns = append(conns, conn)
	}
	require.NoError(t, listener.SetInboundUsers(in.Name(), []C.InboundUser{bob}))
	for i, a := range addrs {
		assert.True(t, failsSoon(conns[i]), "alice's session on %s is closed", a)
		conn, err := echoSession(p.newOut(t, netip.MustParseAddrPort(a), bob), echo)
		if assert.NoError(t, err, "bob on %s", a) {
			_ = conn.Close()
		}
	}
}

// TestNaiveSudokuReloadUsersInPlace: a configuration reload that changes
// only the users keeps the listener and the sessions of the others.
func TestNaiveSudokuReloadUsersInPlace(t *testing.T) {
	setupRuntimeTunnel()
	echo := startEchoServer(t)
	for _, proto := range []string{"naive-h1", "sudoku"} {
		t.Run(proto, func(t *testing.T) {
			p := runtimeProto(t, proto)
			name := "runtime-users-reload-" + proto
			alice, bob, carol := p.newUser("alice"), p.newUser("bob"), p.newUser("carol")
			in := p.newIn(t, name, []C.InboundUser{alice, bob})
			addr := startRuntimeInbound(t, in)
			aliceConn, err := echoSession(p.newOut(t, addr, alice), echo)
			require.NoError(t, err)
			defer aliceConn.Close()
			bobConn, err := echoSession(p.newOut(t, addr, bob), echo)
			require.NoError(t, err)
			defer bobConn.Close()

			reload := func(users ...C.InboundUser) {
				listener.PatchInboundListeners(map[string]C.InboundListener{name: p.newIn(t, name, users)}, tunnel.Tunnel, true)
				running, _ := listener.GetInbound(name)
				require.Same(t, in, running, "the listener is kept")
				got, err := listener.InboundUsers(name)
				require.NoError(t, err)
				require.ElementsMatch(t, users, got)
			}
			if proto == "naive-h1" {
				reload(alice, carol)
			} else {
				reload(carol, alice)
			}
			require.NoError(t, ping(aliceConn), "alice stays")
			assert.True(t, failsSoon(bobConn), "bob is gone")
			require.NoError(t, listener.RemoveInboundUser(name, "carol"))
			reload(alice, carol)
			require.NoError(t, ping(aliceConn), "alice stays")
		})
	}
}
