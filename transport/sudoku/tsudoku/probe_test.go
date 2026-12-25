package tsudoku

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func tcpPair(t *testing.T) (client, server net.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	client, err = net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	server, err = ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })
	return client, server
}

// A server too busy to read in time must not take a client that has already
// sent its hello for a silent probe.
func TestProbeReadsWhatArrivedInTime(t *testing.T) {
	client, server := tcpPair(t)
	_, err := client.Write([]byte("POST "))
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond) // arrived
	p := &probe{Conn: server, start: time.Now().Add(-2 * probeFirst)}
	b := make([]byte, 16)
	n, err := p.Read(b)
	require.NoError(t, err)
	require.Equal(t, "POST ", string(b[:n]))
	require.Equal(t, "POST ", string(p.sent))
}

// A silent client is still given up after probeFirst.
func TestProbeGivesUpOnSilence(t *testing.T) {
	_, server := tcpPair(t)
	start := time.Now()
	p := &probe{Conn: server, start: start}
	_, err := p.Read(make([]byte, 16))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.GreaterOrEqual(t, time.Since(start), probeFirst)
	require.Less(t, time.Since(start), 10*probeFirst)
	require.Empty(t, p.sent)
}
