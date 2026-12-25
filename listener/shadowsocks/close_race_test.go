package shadowsocks

import (
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/transport/shadowsocks/core"

	"github.com/stretchr/testify/require"
)

// A datagram that does not decrypt fails the read, and the read loop looks
// whether the listener was closed. That must not race with Close (seen under
// -race only).
func TestUDPCloseAfterBadDatagram(t *testing.T) {
	cipher, err := core.PickCipher("aes-128-gcm", nil, "password")
	require.NoError(t, err)
	l, err := NewUDP("127.0.0.1:0", inbound.NewListenConfig(), cipher, nil)
	require.NoError(t, err)
	client, err := net.Dial("udp", l.LocalAddr().String())
	require.NoError(t, err)
	defer client.Close()
	_, err = client.Write(make([]byte, 256))
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond) // the loop has looked
	require.NoError(t, l.Close())
}
