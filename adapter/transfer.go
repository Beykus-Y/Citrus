package adapter

// The transfer test: a request that also reads the body. The delay test
// (Proxy.URLTest) sends one HEAD and passes as soon as the response headers
// arrive, a few hundred bytes. Some networks let a TLS connection through and
// then stop forwarding server data after the first tens of kilobytes, so a
// proxy that passes the delay test can still be unusable.
//
// Transfer is the test itself, behind GET /proxies/{name}/transfer. With
// SetTransferTest it becomes a part of the delay test of one URL, which is how
// a health check with min-bytes runs it.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
)

const (
	// TransferMaxBytes bounds the body a test may ask for.
	TransferMaxBytes = 1 << 20
	// TransferDefaultStall is the longest pause between body reads.
	TransferDefaultStall = 3 * time.Second
	TransferMinStall     = 100 * time.Millisecond

	// transferDefaultTimeout is the timeout of a health check that sets none.
	transferDefaultTimeout = 5 * time.Second
	// transferSlots is how many transfers of health checks run at once in the
	// whole core, however many groups and providers are checked: together they
	// download at most transferSlots bodies at a time.
	transferSlots = 4
	// transferMinWindow keeps the HTTP/2 window of a small test usable.
	transferMinWindow = 16 << 10
)

// TransferOptions says when a transfer passes.
type TransferOptions struct {
	Expected utils.IntRanges[uint16] // nil: any status
	// MinBytes fails a body that ends before that much arrived; the test
	// stops, and passes, after MaxBytes.
	MinBytes, MaxBytes int64
	// Stall is the longest pause between body reads.
	Stall time.Duration
	// Window, when set, is the HTTP/2 receive window: what a server may send
	// beyond the bytes read. 0 leaves the default of 4 MiB.
	Window int
}

// TransferResult is a test that passed. Delay is comparable to the delay
// test's: the time until the response headers.
type TransferResult struct {
	Delay    int64  `json:"delay"`   // ms until the response headers
	Elapsed  int64  `json:"elapsed"` // ms until the body was read
	Bytes    int64  `json:"bytes"`
	Status   int    `json:"status"`
	Protocol string `json:"protocol"` // "HTTP/2.0" or "HTTP/1.1"
	// Stage is where a test failed: TransferStageDial or TransferStageRequest.
	// Empty for one that passed or did not get to the dial.
	Stage string `json:"-"`
}

const (
	TransferStageDial    = "dial"    // the proxy did not connect
	TransferStageRequest = "request" // it did, the target gave no good answer through it
)

// TransferError is a test that failed after the headers; Bytes is how much of
// the body arrived.
type TransferError struct {
	err   error
	Bytes int64
}

func (e *TransferError) Error() string { return e.err.Error() }
func (e *TransferError) Unwrap() error { return e.err }

// ErrTransferStalled is in the error of a test that ended with a stall.
var ErrTransferStalled = errors.New("transfer stalled")

// Transfer runs one transfer test through p with a GET of the https URL
// target. The certificate is verified against the system roots for the URL's
// host, redirects are not followed. It does not touch the delay history.
func Transfer(ctx context.Context, p C.Proxy, target *url.URL, o TransferOptions) (TransferResult, error) {
	var out TransferResult
	port := target.Port()
	if port == "" {
		port = "443"
	}
	var metadata C.Metadata
	if err := metadata.SetRemoteAddress(net.JoinHostPort(target.Hostname(), port)); err != nil {
		return out, err
	}
	tlsConfig, err := ca.GetTLSConfig(ca.Option{})
	if err != nil {
		return out, err
	}
	var connected atomic.Bool // the dial can outlive a request that was canceled
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			m := metadata
			conn, err := p.DialContext(ctx, &m)
			if err != nil {
				return nil, err
			}
			connected.Store(true)
			return conn, nil
		},
		TLSClientConfig:     tlsConfig,
		ForceAttemptHTTP2:   true, // ALPN h2, http/1.1
		DisableKeepAlives:   true,
		DisableCompression:  true, // count the bytes the network carried
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if o.Window > 0 {
		transport.HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerStream: o.Window}
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// A stall cancels the request; stalled tells it from the caller's deadline.
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target.String(), nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("Accept-Encoding", "identity")

	start := time.Now()
	resp, err := client.Do(req)
	out.Stage = TransferStageDial
	if connected.Load() {
		out.Stage = TransferStageRequest
	}
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	out.Delay = transferMS(time.Since(start))
	out.Status, out.Protocol = resp.StatusCode, resp.Proto
	if o.Expected != nil && !o.Expected.Check(uint16(resp.StatusCode)) {
		return out, fmt.Errorf("HTTP %d did not match the expected status", resp.StatusCode)
	}

	var stalled atomic.Bool
	watchdog := time.AfterFunc(o.Stall, func() { stalled.Store(true); cancel() })
	defer watchdog.Stop()
	buf := make([]byte, 32<<10)
	for out.Bytes < o.MaxBytes {
		chunk := buf
		if rest := o.MaxBytes - out.Bytes; rest < int64(len(chunk)) {
			chunk = chunk[:rest]
		}
		n, readErr := resp.Body.Read(chunk)
		if n > 0 {
			out.Bytes += int64(n)
			watchdog.Reset(o.Stall)
		}
		if readErr == io.EOF {
			if out.Bytes < o.MinBytes {
				return out, &TransferError{fmt.Errorf("body ended after %d bytes, min-bytes is %d", out.Bytes, o.MinBytes), out.Bytes}
			}
			break
		}
		if readErr != nil {
			if stalled.Load() {
				return out, &TransferError{fmt.Errorf("%w after %d bytes: nothing arrived for %d ms", ErrTransferStalled, out.Bytes, o.Stall.Milliseconds()), out.Bytes}
			}
			return out, &TransferError{fmt.Errorf("after %d bytes: %w", out.Bytes, readErr), out.Bytes}
		}
	}
	out.Elapsed = transferMS(time.Since(start))
	out.Stage = ""
	return out, nil
}

// transferMS is d in milliseconds, at least 1 so that success never reads as 0.
func transferMS(d time.Duration) int64 {
	if ms := d.Milliseconds(); ms > 1 {
		return ms
	}
	return 1
}

// TransferTest is the transfer that a health check adds to its delay test.
type TransferTest struct {
	MinBytes int64
	Stall    time.Duration
}

// NewTransferTest checks the min-bytes and stall (ms, 0: the default) of a
// health check of rawURL with the given timeout (ms, 0: the default). It
// returns nil when min-bytes is not set.
func NewTransferTest(rawURL string, minBytes int64, stallMS, timeoutMS int) (*TransferTest, error) {
	if minBytes == 0 {
		if stallMS != 0 {
			return nil, errors.New("stall needs min-bytes")
		}
		return nil, nil
	}
	if minBytes < 0 || minBytes > TransferMaxBytes {
		return nil, fmt.Errorf("min-bytes must be 1-%d", TransferMaxBytes)
	}
	// The default test URLs answer without a body.
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("min-bytes needs its own https url, of a file of at least %d bytes", minBytes)
	}
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = transferDefaultTimeout
	}
	stall := time.Duration(stallMS) * time.Millisecond
	if stallMS == 0 {
		stall = min(TransferDefaultStall, timeout)
	} else if stall < TransferMinStall || stall > timeout {
		return nil, fmt.Errorf("stall must be %d ms to the timeout (%d ms)", TransferMinStall.Milliseconds(), timeout.Milliseconds())
	}
	return &TransferTest{MinBytes: minBytes, Stall: stall}, nil
}

type urlTransfer struct {
	url    string
	target *url.URL
	test   TransferTest
}

// SetTransferTest makes a transfer a part of every delay test of rawURL
// through p: the health checks of all groups and providers with that URL and
// the delay API, so that no test without it can bring a frozen proxy back to
// life. Of two tests set for one URL the larger stays.
func (p *Proxy) SetTransferTest(rawURL string, test TransferTest) {
	rawURL = strings.TrimSpace(rawURL)
	target, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	for {
		old := p.transfers.Load()
		var list []urlTransfer
		if old != nil {
			for _, t := range *old {
				if t.url != rawURL {
					list = append(list, t)
				} else if t.test.MinBytes >= test.MinBytes {
					return
				}
			}
		}
		list = append(list, urlTransfer{rawURL, target, test})
		if p.transfers.CompareAndSwap(old, &list) {
			return
		}
	}
}

func (p *Proxy) transferFor(rawURL string) *urlTransfer {
	if list := p.transfers.Load(); list != nil {
		for i := range *list {
			if (*list)[i].url == rawURL {
				return &(*list)[i]
			}
		}
	}
	return nil
}

var (
	transferSem = make(chan struct{}, transferSlots)

	errNoTransferSlot = errors.New("the transfer test did not run: too many others were running")
)

// run waits for a slot and transfers. A timeout bounds the transfer but not
// the wait: how long others take says nothing about p.
func (t *urlTransfer) run(ctx context.Context, timeout time.Duration, p C.Proxy, expected utils.IntRanges[uint16]) error {
	select {
	case transferSem <- struct{}{}:
		defer func() { <-transferSem }()
	case <-ctx.Done():
		return errNoTransferSlot
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	_, err := Transfer(ctx, p, t.target, TransferOptions{
		Expected: expected,
		MinBytes: t.test.MinBytes,
		MaxBytes: t.test.MinBytes,
		Stall:    t.test.Stall,
		Window:   int(max(t.test.MinBytes, transferMinWindow)),
	})
	return err
}
