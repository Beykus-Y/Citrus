package xhttp

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lostUploadServer answers the download of a packet-up session with what
// download writes and keeps it open; every upload is lost on the way (a CDN
// answers 502), so the server never gets that part of the stream.
func lostUploadServer(t *testing.T, download func(w io.Writer, done <-chan struct{})) *Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		if download != nil {
			download(flushWriter{w}, r.Context().Done())
		}
		<-r.Context().Done()
	})}
	go func() { _ = server.Serve(ln) }()
	client, err := NewClient(&Config{Host: "example.com", Path: "/xhttp", Mode: "packet-up"}, func() http.RoundTripper {
		return NewTransport(func(ctx context.Context) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", ln.Addr().String())
		}, func(_ context.Context, c net.Conn, _ bool) (net.Conn, error) { return c, nil }, nil, []string{"h2"}, 0, 0)
	}, nil, false)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client
}

func setLostUploadTimeout(t *testing.T, d time.Duration) {
	old := lostUploadTimeout
	lostUploadTimeout = d
	t.Cleanup(func() { lostUploadTimeout = old })
}

type flushWriter struct{ w http.ResponseWriter }

func (f flushWriter) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	f.w.(http.Flusher).Flush()
	return n, err
}

// An application that has sent its request only waits for the answer. When the
// request is lost the server waits for it as well, so nobody would ever end
// the connection.
func TestPacketUpLostUploadEndsTheRead(t *testing.T) {
	setLostUploadTimeout(t, 200*time.Millisecond)
	client := lostUploadServer(t, nil)
	conn, err := client.Dial(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("request"))
	require.NoError(t, err)

	read := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		read <- err
	}()
	select {
	case err := <-read:
		assert.Error(t, err)
	case <-time.After(lostUploadTimeout + 10*time.Second):
		t.Fatal("the read still waits for an answer to a lost request")
	}
}

// The download still delivers what the server sends after an upload was lost,
// for as long as something comes, and a pause of the reader does not count.
func TestPacketUpLostUploadKeepsTheDownload(t *testing.T) {
	const timeout = time.Second
	setLostUploadTimeout(t, timeout)
	client := lostUploadServer(t, func(w io.Writer, done <-chan struct{}) {
		for i := 0; i < 15; i++ { // 3 s in all, the pauses well within the timeout
			select {
			case <-done:
				return
			case <-time.After(timeout / 5):
			}
			_, _ = w.Write([]byte("x"))
		}
	})
	conn, err := client.Dial(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("request"))
	require.NoError(t, err)

	buf := make([]byte, 15)
	_, err = io.ReadFull(conn, buf[:3])
	require.NoError(t, err)
	time.Sleep(timeout * 3 / 2) // the application is busy
	_, err = io.ReadFull(conn, buf[3:])
	require.NoError(t, err)
	_, err = conn.Read(buf)
	assert.Error(t, err)
}
