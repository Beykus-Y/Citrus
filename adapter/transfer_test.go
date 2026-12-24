package adapter

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"

	"encoding/pem"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const transferTestURL = "https://example.com/file"

// transferServer answers as https://example.com/file (the name in the
// httptest certificate). A HEAD always passes; get answers the GET.
type transferServer struct {
	*httptest.Server
	heads, gets, active, peak atomic.Int64
	sent                      atomic.Int64
}

func newTransferServer(t *testing.T, http2 bool, get func(s *transferServer, w http.ResponseWriter, r *http.Request)) *transferServer {
	t.Helper()
	s := &transferServer{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			s.heads.Add(1)
			return
		}
		s.gets.Add(1)
		n := s.active.Add(1)
		defer s.active.Add(-1)
		for old := s.peak.Load(); n > old && !s.peak.CompareAndSwap(old, n); old = s.peak.Load() {
		}
		get(s, w, r)
	}))
	s.EnableHTTP2 = http2
	s.StartTLS()
	t.Cleanup(s.Close)
	require.NoError(t, ca.AddCertificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))))
	t.Cleanup(ca.ResetCertificate)
	return s
}

// body sends size bytes, freezing after freezeAfter of them when that is set.
func body(size, freezeAfter int) func(s *transferServer, w http.ResponseWriter, r *http.Request) {
	return func(s *transferServer, w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat("x", 4<<10))
		for sent := 0; sent < size; sent += len(chunk) {
			if freezeAfter > 0 && sent >= freezeAfter {
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
			n, err := w.Write(chunk)
			s.sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}
}

// serverProxy dials the test server whatever the destination is.
type serverProxy struct {
	*outbound.Base
	addr string
}

func (p *serverProxy) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(c, p), nil
}

func (s *transferServer) proxy(name string) *Proxy {
	return NewProxy(&serverProxy{outbound.NewBase(outbound.BaseOption{Name: name, Type: C.Direct}), s.Listener.Addr().String()})
}

func delayTest(p *Proxy, timeout time.Duration) (uint16, error) {
	return p.URLTestTimeout(context.Background(), timeout, transferTestURL, nil)
}

// A connection that freezes after 16 KiB passes the ordinary delay test, which
// stays as it was; with a transfer test it does not, through the delay API too.
func TestTransferTestFindsFrozenProxy(t *testing.T) {
	s := newTransferServer(t, true, body(256<<10, 16<<10))
	p := s.proxy("frozen")

	delay, err := delayTest(p, 5*time.Second)
	require.NoError(t, err)
	assert.NotZero(t, delay)
	assert.True(t, p.AliveForTestUrl(transferTestURL))
	assert.Zero(t, s.gets.Load(), "the ordinary test must not download")

	p.SetTransferTest(transferTestURL, TransferTest{MinBytes: 64 << 10, Stall: 200 * time.Millisecond})
	start := time.Now()
	delay, err = delayTest(p, 5*time.Second)
	assert.ErrorIs(t, err, ErrTransferStalled)
	assert.Zero(t, delay)
	assert.False(t, p.AliveForTestUrl(transferTestURL))
	assert.EqualValues(t, 0xffff, p.LastDelayForTestUrl(transferTestURL))
	assert.Less(t, time.Since(start), 3*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = p.URLTest(ctx, transferTestURL, nil)
	assert.ErrorIs(t, err, ErrTransferStalled)
	assert.False(t, p.AliveForTestUrl(transferTestURL))
}

func TestTransferTestPasses(t *testing.T) {
	for name, h2 := range map[string]bool{"h2": true, "http1": false} {
		t.Run(name, func(t *testing.T) {
			s := newTransferServer(t, h2, body(64<<10, 0))
			p := s.proxy("good")
			p.SetTransferTest(transferTestURL, TransferTest{MinBytes: 64 << 10, Stall: time.Second})
			delay, err := delayTest(p, 5*time.Second)
			require.NoError(t, err)
			assert.NotZero(t, delay)
			assert.Equal(t, delay, p.LastDelayForTestUrl(transferTestURL))
			assert.Len(t, p.DelayHistoryForTestUrl(transferTestURL), 1)
			assert.EqualValues(t, 1, s.gets.Load())

			// a body that ends early is not what was asked for
			p.SetTransferTest(transferTestURL, TransferTest{MinBytes: 65 << 10, Stall: time.Second})
			_, err = delayTest(p, 5*time.Second)
			assert.ErrorContains(t, err, "min-bytes is 66560")
			assert.False(t, p.AliveForTestUrl(transferTestURL))
		})
	}
}

// The test stops at min-bytes, and the HTTP/2 window keeps the server from
// sending much more than that on a fast link.
func TestTransferTestBoundsBytes(t *testing.T) {
	s := newTransferServer(t, true, body(64<<20, 0))
	p := s.proxy("big")
	p.SetTransferTest(transferTestURL, TransferTest{MinBytes: 64 << 10, Stall: time.Second})
	_, err := delayTest(p, 5*time.Second)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return s.active.Load() == 0 }, 5*time.Second, 10*time.Millisecond)
	assert.LessOrEqual(t, s.sent.Load(), int64(192<<10))
}

// Many proxies checked at once download a few at a time, and the wait for the
// others does not count against the timeout of a proxy.
func TestTransferTestBoundsConcurrency(t *testing.T) {
	s := newTransferServer(t, true, func(s *transferServer, w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		body(4<<10, 0)(s, w, r)
	})
	const proxies, timeout = 40, time.Second // 40/4*150 ms = 1.5 s in all
	var wg sync.WaitGroup
	for i := 0; i < proxies; i++ {
		p := s.proxy("p")
		p.SetTransferTest(transferTestURL, TransferTest{MinBytes: 4 << 10, Stall: time.Second})
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := p.URLTestTimeout(context.Background(), timeout, transferTestURL, nil)
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	assert.EqualValues(t, proxies, s.gets.Load())
	assert.LessOrEqual(t, s.peak.Load(), int64(transferSlots))
}

// A test that never got its turn says nothing about the proxy.
func TestTransferTestWithoutSlotKeepsState(t *testing.T) {
	s := newTransferServer(t, true, body(64<<10, 0))
	p := s.proxy("waiting")
	p.SetTransferTest(transferTestURL, TransferTest{MinBytes: 4 << 10, Stall: time.Second})
	_, err := delayTest(p, 5*time.Second)
	require.NoError(t, err)
	for i := 0; i < transferSlots; i++ {
		transferSem <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err = p.URLTest(ctx, transferTestURL, nil)
	for i := 0; i < transferSlots; i++ {
		<-transferSem
	}
	assert.True(t, errors.Is(err, errNoTransferSlot), err)
	assert.True(t, p.AliveForTestUrl(transferTestURL))
	assert.Len(t, p.DelayHistoryForTestUrl(transferTestURL), 1)
}

func TestTransferTestSkippedForDeadProxy(t *testing.T) {
	s := newTransferServer(t, true, body(64<<10, 0))
	p := s.proxy("p")
	p.SetTransferTest(transferTestURL, TransferTest{MinBytes: 4 << 10, Stall: time.Second})
	// the other URLs of the proxy are tested as before
	_, err := p.URLTestTimeout(context.Background(), 5*time.Second, "https://example.com/other", nil)
	require.NoError(t, err)
	assert.Zero(t, s.gets.Load())
	s.Close()
	_, err = delayTest(p, time.Second)
	assert.Error(t, err)
	assert.Zero(t, s.gets.Load())
	assert.False(t, p.AliveForTestUrl(transferTestURL))
}

func TestSetTransferTestKeepsLarger(t *testing.T) {
	p := (&transferServer{Server: httptest.NewServer(nil)}).proxy("p")
	p.SetTransferTest(transferTestURL, TransferTest{MinBytes: 2, Stall: 1})
	p.SetTransferTest(transferTestURL, TransferTest{MinBytes: 1, Stall: 2})
	assert.Equal(t, TransferTest{MinBytes: 2, Stall: 1}, p.transferFor(transferTestURL).test)
	p.SetTransferTest(transferTestURL, TransferTest{MinBytes: 3, Stall: 3})
	assert.Equal(t, TransferTest{MinBytes: 3, Stall: 3}, p.transferFor(transferTestURL).test)
	assert.Len(t, *p.transfers.Load(), 1)
}

func TestNewTransferTest(t *testing.T) {
	test, err := NewTransferTest("", 0, 0, 0)
	require.NoError(t, err)
	assert.Nil(t, test)

	for _, tc := range []struct {
		minBytes       int64
		stall, timeout int
		want           time.Duration
	}{
		{1, 0, 0, 3 * time.Second},
		{TransferMaxBytes, 0, 2000, 2 * time.Second},
		{1, 100, 0, 100 * time.Millisecond},
		{1, 5000, 0, 5 * time.Second},
	} {
		test, err := NewTransferTest(transferTestURL, tc.minBytes, tc.stall, tc.timeout)
		require.NoError(t, err)
		assert.Equal(t, TransferTest{MinBytes: tc.minBytes, Stall: tc.want}, *test)
	}

	for name, f := range map[string]func() (*TransferTest, error){
		"negative":         func() (*TransferTest, error) { return NewTransferTest(transferTestURL, -1, 0, 0) },
		"too large":        func() (*TransferTest, error) { return NewTransferTest(transferTestURL, TransferMaxBytes+1, 0, 0) },
		"no url":           func() (*TransferTest, error) { return NewTransferTest("", 1, 0, 0) },
		"http":             func() (*TransferTest, error) { return NewTransferTest("http://example.com/", 1, 0, 0) },
		"stall alone":      func() (*TransferTest, error) { return NewTransferTest(transferTestURL, 0, 500, 0) },
		"stall too short":  func() (*TransferTest, error) { return NewTransferTest(transferTestURL, 1, 99, 0) },
		"stall over limit": func() (*TransferTest, error) { return NewTransferTest(transferTestURL, 1, 2001, 2000) },
	} {
		_, err := f()
		assert.Error(t, err, name)
	}
}
