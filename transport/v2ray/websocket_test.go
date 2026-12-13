package v2ray

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gobwas/ws"
)

// A control frame may carry at most 125 bytes (RFC 6455, 5.5). The reader of
// websocketConn skips the header check, so the declared length must be
// rejected before the control handler allocates a buffer for it.
func TestWebsocketConnRejectsOversizedControlFrame(t *testing.T) {
	mask := [4]byte{1, 2, 3, 4}
	for _, tc := range []struct {
		name       string
		length     int64
		fragmented bool
	}{
		{"ping just over the limit", ws.MaxControlFramePayloadSize + 1, false},
		{"ping declaring a huge payload", 1 << 62, false},
		{"ping inside a fragmented message", 1 << 62, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			conn := newWebsocketConn(server, ws.StateServerSide)

			go func() {
				if tc.fragmented {
					// The first fragment of a binary message: the ping that
					// follows is an intermediate control frame.
					if ws.WriteHeader(client, ws.Header{OpCode: ws.OpBinary, Masked: true, Mask: mask, Length: 1}) != nil {
						return
					}
					if _, err := client.Write([]byte{'x' ^ mask[0]}); err != nil {
						return
					}
				}
				_ = ws.WriteHeader(client, ws.Header{Fin: true, OpCode: ws.OpPing, Masked: true, Mask: mask, Length: tc.length})
			}()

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
				if !errors.Is(err, ws.ErrProtocolControlPayloadOverflow) {
					t.Fatalf("Read error = %v, want %v", err, ws.ErrProtocolControlPayloadOverflow)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Read did not reject the oversized control frame")
			}
		})
	}
}

// Control frames within the limit are still answered.
func TestWebsocketConnAnswersPing(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	conn := newWebsocketConn(server, ws.StateServerSide)

	mask := [4]byte{1, 2, 3, 4}
	payload := []byte("ping")
	masked := make([]byte, len(payload))
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	go func() {
		if ws.WriteHeader(client, ws.Header{Fin: true, OpCode: ws.OpPing, Masked: true, Mask: mask, Length: int64(len(payload))}) != nil {
			return
		}
		_, _ = client.Write(masked)
	}()
	go func() {
		b := make([]byte, 64)
		_, _ = conn.Read(b)
	}()

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	h, err := ws.ReadHeader(client)
	if err != nil {
		t.Fatalf("read pong header: %v", err)
	}
	if h.OpCode != ws.OpPong || h.Length != int64(len(payload)) {
		t.Fatalf("got %v with length %d, want a pong with length %d", h.OpCode, h.Length, len(payload))
	}
	got := make([]byte, h.Length)
	if _, err := client.Read(got); err != nil {
		t.Fatalf("read pong payload: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("pong payload = %q, want %q", got, payload)
	}
}
