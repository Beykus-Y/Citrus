//go:build go1.24

package xhttp

import (
	"context"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// heavyConn stands for a TLS connection: its state is what a closed connection must not keep.
type heavyConn struct {
	net.Conn
	state []byte
}

// TestClosedConnIsReleased: the TLS state of a
// closed XHTTP connection over HTTP/2 is garbage at once. The HTTP/2 client keeps
// timers on a closed connection (idle: up to 300 s, ping: 45 s), and through them
// every closed connection held about 60 KB.
func TestClosedConnIsReleased(t *testing.T) {
	const conns = 20
	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(true)
			server := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				if mode == "packet-up" && r.Method == http.MethodPost {
					_, _ = io.Copy(io.Discard, r.Body)
					return
				}
				_, _ = w.Write([]byte("hi"))
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			})}
			go func() { _ = server.Serve(ln) }()
			defer func() { _ = server.Close() }()

			var tlsFreed atomic.Int64
			client, err := NewClient(&Config{Host: "example.com", Path: "/", Mode: mode, ReuseConfig: &ReuseConfig{HMaxRequestTimes: "1"}}, func() http.RoundTripper {
				return NewTransport(func(ctx context.Context) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "tcp", ln.Addr().String())
				}, func(_ context.Context, raw net.Conn, _ bool) (net.Conn, error) {
					conn := &heavyConn{Conn: raw, state: make([]byte, 32<<10)}
					runtime.AddCleanup(conn, func(int) { tlsFreed.Add(1) }, 0)
					return conn, nil
				}, nil, []string{"h2"}, 0, 0)
			}, nil, false)
			require.NoError(t, err)
			defer func() { _ = client.Close() }()

			for i := 0; i < conns; i++ {
				conn, err := client.Dial(context.Background())
				require.NoError(t, err)
				_, err = conn.Write([]byte("hello"))
				require.NoError(t, err)
				_, err = io.ReadFull(conn, make([]byte, 2))
				require.NoError(t, err)
				require.NoError(t, conn.Close())
			}

			require.Eventually(t, func() bool {
				runtime.GC()
				return tlsFreed.Load() == conns
			}, 5*time.Second, 50*time.Millisecond, "closed connections are still held")
		})
	}
}

type closeHangs struct {
	heavyConn
	started, release chan struct{}
}

func (c *closeHangs) Close() error {
	close(c.started)
	<-c.release
	return c.Conn.Close()
}

func (c *closeHangs) NetConn() net.Conn { return c.Conn }

// A TLS close can hang on a dead peer. The HTTP/2 client then closes the
// connection under it, which it must still find; afterwards there is none.
func TestReleasedConnDuringClose(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	inner := &closeHangs{heavyConn: heavyConn{Conn: a}, started: make(chan struct{}), release: make(chan struct{})}
	conn := newReleasedConn(inner)
	closed := make(chan error, 1)
	go func() { closed <- conn.Close() }()
	<-inner.started
	require.Equal(t, a, conn.NetConn())
	close(inner.release)
	require.NoError(t, <-closed)

	require.True(t, conn.NetConn() == nil)
	require.ErrorIs(t, conn.Close(), net.ErrClosed)
	_, err := conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = conn.Write([]byte("x"))
	require.ErrorIs(t, err, net.ErrClosed)
	require.ErrorIs(t, conn.SetDeadline(time.Now()), net.ErrClosed)
	require.NotNil(t, conn.LocalAddr())
	require.NotNil(t, conn.RemoteAddr())
}
