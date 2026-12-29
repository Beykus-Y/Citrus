package xhttp

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// Close comes from another goroutine than Write, as in the relay: no panic, and
// the blocked Write returns.
func TestPacketUpConcurrentWriteAndClose(t *testing.T) {
	server, _ := newPacketUpTestServer(t, 0, http.StatusOK)
	cfg := &Config{Host: server.Listener.Addr().String(), Path: "/xhttp"}

	var workers sync.WaitGroup
	for i := 0; i < 8; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := 0; j < 40; j++ {
				w := newTestPacketUpWriter(cfg, onlyRoundTripper{server.Client().Transport}, 64<<10, Range{0, 0})
				done := make(chan struct{})
				go func() {
					defer close(done)
					chunk := make([]byte, 16<<10)
					for {
						if _, err := w.Write(chunk); err != nil {
							return
						}
					}
				}()
				time.Sleep(time.Millisecond)
				_ = w.Close()
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Error("Write did not return after Close")
					return
				}
			}
		}()
	}
	workers.Wait()
}

// Whatever Write has taken before Close shut the door goes out, however the two
// calls overlap.
func TestPacketUpCloseLosesNothingAccepted(t *testing.T) {
	var sent atomic.Int64
	transport := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		n, err := io.Copy(io.Discard, req.Body)
		if err != nil {
			return nil, err
		}
		sent.Add(n)
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	for i := 0; i < 2000; i++ {
		sent.Store(0)
		w := newTestPacketUpWriter(&Config{Host: "example.com", Path: "/xhttp"}, transport, 1<<20, Range{1000, 1000})
		w.lastWrite = time.Now() // only Close flushes
		var accepted int64
		started, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			close(started)
			for {
				n, err := w.Write([]byte("0123456789"))
				if err != nil {
					return
				}
				accepted += int64(n)
			}
		}()
		<-started
		require.NoError(t, w.Close())
		<-done
		require.GreaterOrEqual(t, sent.Load(), accepted, "attempt %d", i)
	}
}

// What Write has accepted is on the wire before Close resets the stream.
func TestStreamUploadTailSurvivesClose(t *testing.T) {
	const size = 64 << 10
	for _, mode := range []string{"stream-one", "stream-up"} {
		t.Run(mode, func(t *testing.T) {
			got := make(chan int64, 1)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(true)
			server := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				if r.Method == http.MethodGet {
					<-r.Context().Done()
					return
				}
				n, _ := io.Copy(io.Discard, r.Body)
				got <- n
			})}
			go func() { _ = server.Serve(ln) }()
			defer server.Close()

			// reuse-settings keep the connection open after the stream, so only the reset counts
			client, err := NewClient(&Config{Host: "example.com", Path: "/", Mode: mode,
				ReuseConfig: &ReuseConfig{MaxConnections: "1"}}, func() http.RoundTripper {
				return NewTransport(func(ctx context.Context) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "tcp", ln.Addr().String())
				}, func(_ context.Context, raw net.Conn, _ bool) (net.Conn, error) { return raw, nil }, nil, []string{"h2"}, 0, 0)
			}, nil, false)
			require.NoError(t, err)
			defer client.Close()

			for i := 0; i < 50; i++ {
				conn, err := client.Dial(context.Background())
				require.NoError(t, err)
				_, err = conn.Write(make([]byte, size))
				require.NoError(t, err)
				require.NoError(t, conn.Close())
				select {
				case n := <-got:
					require.EqualValues(t, size, n, "attempt %d", i)
				case <-time.After(5 * time.Second):
					t.Fatal("the server saw no end of the upload")
				}
			}
		})
	}
}
