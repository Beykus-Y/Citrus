package dns

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// A query that began before ResetConnection and is answered after it must not
// put its connection, made on the old network, back among the idle ones.
func TestDoTConnectionFromBeforeResetIsNotKept(t *testing.T) {
	dot := newDoTClient("192.0.2.1:853", nil, nil, nil, "")
	conn, peer := net.Pipe()
	defer peer.Close()

	dot.ResetConnection() // while the query with conn is in flight
	dot.keepConn(conn, 0)
	assert.Zero(t, dot.connections.Len())
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := peer.Read(make([]byte, 1))
	assert.ErrorContains(t, err, "EOF")

	next, nextPeer := net.Pipe()
	defer nextPeer.Close()
	defer next.Close()
	dot.keepConn(next, dot.generation)
	assert.Equal(t, 1, dot.connections.Len())
}
