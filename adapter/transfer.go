package adapter

// The transfer test: a request that also reads the body. The delay test
// (Proxy.URLTest) sends one HEAD and passes as soon as the response headers
// arrive, a few hundred bytes. Some networks let a TLS connection through and
// then stop forwarding server data after the first tens of kilobytes, so a
// proxy that passes the delay test can still be unusable.
//
// Transfer is the test itself, behind GET /proxies/{name}/transfer.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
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
}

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
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			m := metadata
			return p.DialContext(ctx, &m)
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
	return out, nil
}

// transferMS is d in milliseconds, at least 1 so that success never reads as 0.
func transferMS(d time.Duration) int64 {
	if ms := d.Milliseconds(); ms > 1 {
		return ms
	}
	return 1
}
