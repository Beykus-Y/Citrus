package httpmask

import (
	"net"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/stretchr/testify/require"
)

// The control handler allocates the length a control frame declares, so a
// frame over the 125 bytes of RFC 6455 has to be rejected by its header.
func TestWSStreamConnRejectsOversizedControlFrame(t *testing.T) {
	for _, side := range []struct {
		name  string
		state ws.State
	}{{"client", ws.StateClientSide}, {"server", ws.StateServerSide}} {
		for _, op := range []ws.OpCode{ws.OpPing, ws.OpPong, ws.OpClose} {
			for _, fragmented := range []bool{false, true} {
				name := side.name + " " + map[ws.OpCode]string{ws.OpPing: "ping", ws.OpPong: "pong", ws.OpClose: "close"}[op]
				if fragmented {
					name += " inside a message"
				}
				t.Run(name, func(t *testing.T) {
					peer, local := net.Pipe()
					defer peer.Close()
					defer local.Close()
					masked := side.state.ServerSide() // the client masks what the server reads
					go func() {
						if fragmented {
							_ = ws.WriteHeader(peer, ws.Header{OpCode: ws.OpBinary, Masked: masked, Length: 1})
							_, _ = peer.Write([]byte{'x'})
						}
						_ = ws.WriteHeader(peer, ws.Header{Fin: true, OpCode: op, Masked: masked, Length: 1 << 62})
					}()
					conn := newWSStreamConn(local, side.state)
					require.NoError(t, local.SetReadDeadline(time.Now().Add(5*time.Second)))
					var err error
					for b := make([]byte, 64); err == nil; {
						_, err = conn.Read(b)
					}
					require.ErrorIs(t, err, ws.ErrProtocolControlPayloadOverflow)
				})
			}
		}
	}
}
