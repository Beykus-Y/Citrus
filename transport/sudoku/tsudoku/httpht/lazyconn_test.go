package httpht

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// The transport dials for a second request and then sends it over the
// connection the first one has just left. The server must not see the
// connection that was dialed for nothing: it hangs up on a silent one, and a
// later push over it would break the carried connection.
func TestDialerOpensNoSilentConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var accepted atomic.Int32
	arrived, answer := make(chan struct{}, 1), make(chan struct{})
	server := &http.Server{
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				accepted.Add(1)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			if strings.HasSuffix(r.URL.Path, "/first") {
				arrived <- struct{}{}
				<-answer
			}
		}),
	}
	go server.Serve(ln)
	defer server.Close()

	d := NewDialer("http://"+ln.Addr().String(), "key", nil, nil)
	defer d.Close()
	post := func(name string) error {
		resp, err := d.hc.Post(d.url+name, "", strings.NewReader("x"))
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.Body.Close()
	}
	// The dial for the second request waits until the first connection is free.
	transport := d.hc.Transport.(*http.Transport)
	dial, dials := transport.DialContext, atomic.Int32{}
	dialing, release, spare := make(chan struct{}), make(chan struct{}), make(chan struct{})
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return dial(ctx, network, addr)
		}
		defer close(spare)
		close(dialing)
		<-release
		return dial(context.WithoutCancel(ctx), network, addr)
	}

	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- post("first") }()
	<-arrived
	go func() { second <- post("second") }()
	<-dialing
	close(answer)
	require.NoError(t, <-first)
	require.NoError(t, <-second, "sent over the first connection")
	close(release)
	<-spare
	time.Sleep(100 * time.Millisecond)
	require.EqualValues(t, 2, dials.Load())
	require.EqualValues(t, 1, accepted.Load(), "a connection without a byte reached the server")
	require.NoError(t, post("third"))
}

func TestLazyConn(t *testing.T) {
	dialErr := errors.New("refused")
	t.Run("a write dials once and the read gets the answer", func(t *testing.T) {
		near, far := net.Pipe()
		dials := 0
		c := newLazyConn(context.Background(), func(context.Context) (net.Conn, error) { dials++; return near, nil })
		read := make(chan string, 1)
		go func() {
			b := make([]byte, 4)
			n, _ := c.Read(b)
			read <- string(b[:n])
		}()
		go func() {
			b := make([]byte, 4)
			_, _ = io.ReadFull(far, b)
			_, _ = far.Write([]byte("pong"))
		}()
		_, err := c.Write([]byte("pi"))
		require.NoError(t, err)
		_, err = c.Write([]byte("ng"))
		require.NoError(t, err)
		require.Equal(t, "pong", <-read)
		require.Equal(t, 1, dials)
		require.NoError(t, c.Close())
		_, err = far.Write([]byte("x"))
		require.Error(t, err, "Close closes the dialed connection")
	})
	t.Run("a failed dial", func(t *testing.T) {
		c := newLazyConn(context.Background(), func(context.Context) (net.Conn, error) { return nil, dialErr })
		_, err := c.Write([]byte("x"))
		require.ErrorIs(t, err, dialErr)
		_, err = c.Read(make([]byte, 1))
		require.ErrorIs(t, err, dialErr)
		require.NoError(t, c.Close())
	})
	t.Run("close without a write", func(t *testing.T) {
		near, far := net.Pipe()
		defer far.Close()
		c := newLazyConn(context.Background(), func(context.Context) (net.Conn, error) { return near, nil })
		read := make(chan error, 1)
		go func() { _, err := c.Read(make([]byte, 1)); read <- err }()
		require.NoError(t, c.Close())
		require.ErrorIs(t, <-read, net.ErrClosed)
		_, err := c.Write([]byte("x"))
		require.ErrorIs(t, err, net.ErrClosed)
		_, err = near.Write([]byte("x"))
		require.ErrorIs(t, err, io.ErrClosedPipe, "a connection dialed after Close is closed")
	})
	t.Run("close during the dial, the request being over", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		started := make(chan struct{})
		c := newLazyConn(ctx, func(ctx context.Context) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		cancel()
		written := make(chan error, 1)
		go func() { _, err := c.Write([]byte("x")); written <- err }()
		<-started
		select {
		case err := <-written:
			t.Fatalf("the end of the request ended the dial: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		require.NoError(t, c.Close())
		require.ErrorIs(t, <-written, net.ErrClosed)
	})
}
