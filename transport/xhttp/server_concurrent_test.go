package xhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Of many downloads of one session that arrive at the same moment exactly one
// is served: the others would run more inner handlers on the same upload
// queue, each taking a part of the client's bytes.
func TestServerHandlerSimultaneousDownloads(t *testing.T) {
	const readers = 16
	for round := 0; round < 20; round++ {
		var handlers atomic.Int32
		h := packetUpHandler(t, ServerOption{
			ConnHandler: func(conn net.Conn, _ *http.Request) {
				handlers.Add(1)
				_, _ = io.Copy(io.Discard, conn)
			},
		})
		require.Equal(t, http.StatusOK, packetUpload(t, h, "s", "0", []byte("hello")))
		session := h.getSession("s")

		start := make(chan struct{})
		status := make(chan int, readers)
		for i := 0; i < readers; i++ {
			go func() {
				<-start
				status <- sessionDownload(t, h, "s")
			}()
		}
		close(start)
		for i := 0; i < readers-1; i++ { // the one that is served does not return yet
			select {
			case code := <-status:
				require.Equal(t, http.StatusConflict, code)
			case <-time.After(10 * time.Second):
				t.Fatal("more than one download is served")
			}
		}
		// its handler may not have started yet
		require.Eventually(t, func() bool { return handlers.Load() > 0 }, 10*time.Second, time.Millisecond)
		h.deleteSession("s", session)
		require.Equal(t, http.StatusOK, <-status)
		require.EqualValues(t, 1, handlers.Load())
	}
}

// Both ends write from several goroutines while either end closes. A response
// must not be written to once its handler has returned (the HTTP server panics
// on that), whichever side closes first.
func TestConcurrentWriteAndClose(t *testing.T) {
	for _, alpn := range []string{"h2", "http/1.1"} {
		for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
			t.Run(alpn+"/"+mode, func(t *testing.T) {
				cfg := Config{Host: "example.com", Path: "/xhttp", Mode: mode, XPaddingBytes: "100-200"}
				hammer := func(conn net.Conn, closeAfter time.Duration) {
					var wg sync.WaitGroup
					for i := 0; i < 3; i++ {
						wg.Add(1)
						go func() {
							defer wg.Done()
							data := make([]byte, 4096)
							for {
								if _, err := conn.Write(data); err != nil {
									return
								}
							}
						}()
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						_, _ = io.Copy(io.Discard, conn)
					}()
					time.Sleep(closeAfter)
					for i := 0; i < 2; i++ {
						wg.Add(1)
						go func() {
							defer wg.Done()
							_ = conn.Close()
						}()
					}
					wg.Wait()
				}

				var accepted atomic.Int32
				var servers sync.WaitGroup
				handler, err := NewServerHandler(ServerOption{Config: cfg, ConnHandler: func(conn net.Conn, _ *http.Request) {
					servers.Add(1)
					defer servers.Done()
					n := accepted.Add(1)
					hammer(conn, time.Duration(n%5)*4*time.Millisecond)
				}})
				require.NoError(t, err)
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				protocols := new(http.Protocols)
				protocols.SetHTTP1(true)
				protocols.SetUnencryptedHTTP2(true)
				server := &http.Server{Handler: handler, Protocols: protocols}
				served := make(chan struct{})
				go func() {
					defer close(served)
					_ = server.Serve(ln)
				}()

				client, err := NewClient(&cfg, func() http.RoundTripper {
					return NewTransport(func(ctx context.Context) (net.Conn, error) {
						return new(net.Dialer).DialContext(ctx, "tcp", ln.Addr().String())
					}, func(_ context.Context, c net.Conn, _ bool) (net.Conn, error) { return c, nil }, nil, []string{alpn}, 0, 0)
				}, nil, false)
				require.NoError(t, err)

				var clients sync.WaitGroup
				for i := 0; i < 40; i++ {
					clients.Add(1)
					go func() {
						defer clients.Done()
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()
						conn, err := client.Dial(ctx)
						if err != nil {
							assert.NoError(t, err)
							return
						}
						// The others may be closed before a slow server gets to them.
						for start := time.Now(); i == 0 && accepted.Load() == 0 && time.Since(start) < 10*time.Second; {
							time.Sleep(time.Millisecond)
						}
						hammer(conn, time.Duration(i%7)*3*time.Millisecond)
					}()
				}
				done := make(chan struct{})
				go func() {
					clients.Wait()
					_ = client.Close()
					_ = server.Close()
					<-served
					servers.Wait()
					close(done)
				}()
				select {
				case <-done:
				case <-time.After(60 * time.Second):
					t.Fatal("a connection does not finish after it was closed")
				}
				assert.NotZero(t, accepted.Load())
			})
		}
	}
}

// A write that starts after Close fails and does not touch the response.
func TestServerConnWriteAfterClose(t *testing.T) {
	w := &closedResponse{}
	c := newHTTPServerConn(w, http.NoBody)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if _, err := c.Write([]byte("x")); err != nil {
					assert.True(t, errors.Is(err, io.ErrClosedPipe))
					return
				}
			}
		}()
	}
	time.Sleep(time.Millisecond)
	_ = c.Close()
	w.finished.Store(true) // the handler returns
	wg.Wait()
	assert.False(t, w.late.Load(), "the response was written to after its handler returned")
}

type closedResponse struct{ finished, late atomic.Bool }

func (w *closedResponse) Header() http.Header { return http.Header{} }
func (w *closedResponse) WriteHeader(int)     {}
func (w *closedResponse) Flush()              { _, _ = w.Write(nil) }
func (w *closedResponse) Write(b []byte) (int, error) {
	if w.finished.Load() {
		w.late.Store(true)
	}
	return len(b), nil
}
