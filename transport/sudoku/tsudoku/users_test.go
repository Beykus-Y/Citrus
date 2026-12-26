package tsudoku

import (
	"encoding/base64"
	"net"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"

	"github.com/stretchr/testify/require"
)

func newUser(t *testing.T, name string) (key string, user C.InboundUser) {
	key, _ = session.GenerateKey()
	credential, err := session.Credential(key)
	require.NoError(t, err)
	return key, C.InboundUser{Name: name, Secret: credential}
}

// The address of a removed user's native UDP session is free for a new
// session at once, and the removed user gets no answer from it.
func TestNativeUDPAddressOfRemovedUser(t *testing.T) {
	serverKey, serverPub := session.GenerateKey()
	aliceKey, alice := newUser(t, "alice")
	bobKey, bob := newUser(t, "bob")
	s, err := NewServer(serverKey, []User{{Credential: alice.Secret, Name: alice.Name}}, 0)
	require.NoError(t, err)
	spc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer spc.Close()
	u := newUDPServer(spc, s)
	go func() {
		for buf := make([]byte, 2048); ; {
			if _, _, err := u.ReadFrom(buf); err != nil {
				return
			}
		}
	}()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()
	hello := func(key string) bool {
		c, err := session.NewClient(serverPub, key, 0)
		require.NoError(t, err)
		msg, _, finish, err := c.PacketHello()
		require.NoError(t, err)
		_, err = pc.WriteTo(msg, spc.LocalAddr())
		require.NoError(t, err)
		_ = pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 2048)
		n, _, err := pc.ReadFrom(buf)
		return err == nil && finish(buf[:n]) == nil
	}
	require.True(t, hello(aliceKey))
	require.False(t, hello(bobKey), "bob is no user yet")
	_, err = s.ReplaceUsers([]C.InboundUser{bob})
	require.NoError(t, err)
	require.False(t, hello(aliceKey), "alice was removed")
	require.True(t, hello(bobKey), "bob takes the address over")
	require.Equal(t, "bob", u.peer(pc.LocalAddr()).user.Name())
}

// A session verified before a replacement does not pass for the user that
// has its UID after it.
func TestVerifiedSessionOfChangedUser(t *testing.T) {
	serverKey, _ := session.GenerateKey()
	_, alice := newUser(t, "alice")
	s, err := NewServer(serverKey, []User{{Credential: alice.Secret, Name: alice.Name}}, 0)
	require.NoError(t, err)
	uid, err := session.CredentialUID(alice.Secret)
	require.NoError(t, err)
	verified := session.User{UID: uid, Credential: alice.Secret}
	c1, c2 := net.Pipe()
	defer c2.Close()
	_, release, err := s.bind(verified, c1)
	require.NoError(t, err)
	defer release()

	// the same UID with another public key
	_, other := newUser(t, "other")
	a, err := base64.RawURLEncoding.DecodeString(alice.Secret)
	require.NoError(t, err)
	o, err := base64.RawURLEncoding.DecodeString(other.Secret)
	require.NoError(t, err)
	changed := C.InboundUser{Name: "alice", Secret: base64.RawURLEncoding.EncodeToString(append(a[:8:8], o[8:]...))}
	_, err = s.ReplaceUsers([]C.InboundUser{changed})
	require.NoError(t, err)
	_, err = c1.Write([]byte{0})
	require.Error(t, err, "the bound session is closed")
	_, _, err = s.bind(verified, c1)
	require.ErrorIs(t, err, errRevoked)
}
