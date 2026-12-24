package v2ray

import (
	"bufio"
	"context"
	"net"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// readUntilError reads conn until it fails and returns the error.
func readUntilError(t *testing.T, conn net.Conn) error {
	t.Helper()
	errCh := make(chan error, 1)
	go func() {
		b := make([]byte, 64)
		for {
			if _, err := conn.Read(b); err != nil {
				errCh <- err
				return
			}
		}
	}()
	select {
	case err := <-errCh:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("Read did not reject the oversized control frame")
		return nil
	}
}

var controlOpCodes = map[string]ws.OpCode{"ping": ws.OpPing, "pong": ws.OpPong, "close": ws.OpClose}

// A malicious server reaches the outbounds through StreamWebsocketConn, with
// the handshake at once or, with early data, inside the first Write.
func TestStreamWebsocketConnRejectsOversizedControlFrame(t *testing.T) {
	for name, op := range controlOpCodes {
		for _, earlyData := range []bool{false, true} {
			testName := name
			if earlyData {
				testName += " after early data"
			}
			t.Run(testName, func(t *testing.T) {
				l, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				defer l.Close()
				done := make(chan struct{})
				defer close(done)
				go func() {
					c, err := l.Accept()
					if err != nil {
						return
					}
					defer c.Close()
					if _, err = http.ReadRequest(bufio.NewReader(c)); err != nil {
						return
					}
					_, _ = c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"))
					_ = ws.WriteHeader(c, ws.Header{Fin: true, OpCode: op, Length: 1 << 62})
					<-done
				}()
				raw, err := net.Dial("tcp", l.Addr().String())
				require.NoError(t, err)
				config := &WebsocketConfig{Host: "127.0.0.1", Port: "80", Path: "/", Headers: http.Header{}}
				if earlyData {
					config.Path = "/?ed=2048"
				}
				conn, err := StreamWebsocketConn(context.Background(), raw, config)
				require.NoError(t, err)
				defer conn.Close()
				if earlyData {
					_, err = conn.Write([]byte("first"))
					require.NoError(t, err)
				}
				require.ErrorIs(t, readUntilError(t, conn), ws.ErrProtocolControlPayloadOverflow)
			})
		}
	}
}

// An unauthenticated client reaches the inbounds through
// StreamUpgradedWebsocketConn, with or without early data in its request.
func TestStreamUpgradedWebsocketConnRejectsOversizedControlFrame(t *testing.T) {
	for name, op := range controlOpCodes {
		for _, earlyData := range []string{"", "Zmlyc3Q"} {
			testName := name
			if earlyData != "" {
				testName += " after early data"
			}
			t.Run(testName, func(t *testing.T) {
				conns := make(chan net.Conn, 1)
				l, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					conn, err := StreamUpgradedWebsocketConn(w, r)
					if err == nil {
						conns <- conn
					}
				})}
				go func() { _ = server.Serve(l) }()
				defer server.Close()

				client, err := net.Dial("tcp", l.Addr().String())
				require.NoError(t, err)
				defer client.Close()
				request := "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
				if earlyData != "" {
					request += "Sec-WebSocket-Protocol: " + earlyData + "\r\n"
				}
				_, err = client.Write([]byte(request + "\r\n"))
				require.NoError(t, err)
				require.NoError(t, ws.WriteHeader(client, ws.Header{Fin: true, OpCode: op, Masked: true, Length: 1 << 62}))
				select {
				case conn := <-conns:
					defer conn.Close()
					require.ErrorIs(t, readUntilError(t, conn), ws.ErrProtocolControlPayloadOverflow)
				case <-time.After(5 * time.Second):
					t.Fatal("no upgraded connection")
				}
			})
		}
	}
}
