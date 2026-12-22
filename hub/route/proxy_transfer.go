package route

// GET /proxies/{name}/transfer: a delay test that also reads the body.
//
// The delay test (adapter.URLTest) sends one HEAD over HTTP/1.1 and passes as
// soon as the response headers arrive, a few hundred bytes. Some networks let
// a TLS connection through and then stop forwarding server data after the
// first tens of kilobytes (the connection stays open and simply freezes), so a
// desync strategy that "passes" the delay test can still leave the service
// unusable. This test sends GET with ALPN h2 and http/1.1, as browsers do,
// reads the body without compression up to max-bytes, and passes when that
// much arrived or the body ended after at least min-bytes, with no stall
// longer than stall ms between reads. A stall reports how many bytes got
// through. ProxyTransfer runs the same test for a caller in the same process
// (the Android client serves no controller).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

const (
	// transferMaxBytes bounds the body read: max-bytes and its default.
	transferMaxBytes = 1 << 20
	// transferMaxTimeout bounds the whole test.
	transferMaxTimeout = 60 * time.Second
	// transferDefaultStall is the longest pause between body reads.
	transferDefaultStall = 3 * time.Second
	transferMinStall     = 100 * time.Millisecond
)

// transferResult is the success response. Delay is comparable to the delay
// test's: the time until the response headers.
type transferResult struct {
	Delay    int64  `json:"delay"`   // ms until the response headers
	Elapsed  int64  `json:"elapsed"` // ms until the body was read
	Bytes    int64  `json:"bytes"`
	Status   int    `json:"status"`
	Protocol string `json:"protocol"` // "HTTP/2.0" or "HTTP/1.1"
}

// transferError is a failed test; Bytes is how much of the body arrived.
type transferError struct {
	err   error
	bytes int64
}

func (e *transferError) Error() string { return e.err.Error() }
func (e *transferError) Unwrap() error { return e.err }

var errTransferStalled = errors.New("transfer stalled")

func getProxyTransfer(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	bad := func(format string, v ...any) {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(fmt.Sprintf(format, v...)))
	}
	target, err := url.Parse(query.Get("url"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" {
		bad("url must be an absolute https URL")
		return
	}
	timeoutMS, err := strconv.ParseInt(query.Get("timeout"), 10, 64)
	timeout := time.Duration(timeoutMS) * time.Millisecond
	if err != nil || timeout <= 0 || timeout > transferMaxTimeout {
		bad("timeout must be 1-%d ms", transferMaxTimeout.Milliseconds())
		return
	}
	expected, err := utils.NewUnsignedRanges[uint16](query.Get("expected"))
	if err != nil {
		bad("expected: %v", err)
		return
	}
	var minBytes int64
	if v := query.Get("min-bytes"); v != "" {
		if minBytes, err = strconv.ParseInt(v, 10, 64); err != nil || minBytes < 0 || minBytes > transferMaxBytes {
			bad("min-bytes must be 0-%d", transferMaxBytes)
			return
		}
	}
	maxBytes := int64(transferMaxBytes)
	if v := query.Get("max-bytes"); v != "" {
		if maxBytes, err = strconv.ParseInt(v, 10, 64); err != nil || maxBytes < 1 || maxBytes > transferMaxBytes {
			bad("max-bytes must be 1-%d", transferMaxBytes)
			return
		}
	}
	if minBytes > maxBytes {
		bad("min-bytes must not exceed max-bytes")
		return
	}
	stall := transferDefaultStall
	if v := query.Get("stall"); v != "" {
		ms, err := strconv.ParseInt(v, 10, 64)
		stall = time.Duration(ms) * time.Millisecond
		if err != nil || stall < transferMinStall || stall > timeout {
			bad("stall must be %d ms to the timeout", transferMinStall.Milliseconds())
			return
		}
	}

	proxy := r.Context().Value(CtxKeyProxy).(C.Proxy)
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	out, err := proxyTransfer(ctx, proxy, target, expected, minBytes, maxBytes, stall)
	if err == nil {
		render.JSON(w, r, out)
		return
	}
	var got int64
	var te *transferError
	if errors.As(err, &te) {
		got = te.bytes
	}
	status, message := http.StatusServiceUnavailable, err.Error()
	if ctx.Err() != nil && !errors.Is(err, errTransferStalled) {
		status, message = http.StatusGatewayTimeout, fmt.Sprintf("transfer test timed out after %d ms: %v", timeoutMS, err)
	}
	log.Debugln("Transfer test for %s failed: %s", proxy.Name(), message)
	render.Status(r, status)
	render.JSON(w, r, render.M{"message": message, "bytes": got})
}

// proxyTransfer runs one transfer test through p. The certificate is verified
// against the system roots for the URL's host, redirects are not followed.
func proxyTransfer(ctx context.Context, p C.Proxy, target *url.URL, expected utils.IntRanges[uint16], minBytes, maxBytes int64, stall time.Duration) (transferResult, error) {
	var out transferResult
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
	if expected != nil && !expected.Check(uint16(resp.StatusCode)) {
		return out, fmt.Errorf("HTTP %d did not match the expected status", resp.StatusCode)
	}

	var stalled atomic.Bool
	watchdog := time.AfterFunc(stall, func() { stalled.Store(true); cancel() })
	defer watchdog.Stop()
	buf := make([]byte, 32<<10)
	for out.Bytes < maxBytes {
		chunk := buf
		if rest := maxBytes - out.Bytes; rest < int64(len(chunk)) {
			chunk = chunk[:rest]
		}
		n, readErr := resp.Body.Read(chunk)
		if n > 0 {
			out.Bytes += int64(n)
			watchdog.Reset(stall)
		}
		if readErr == io.EOF {
			if out.Bytes < minBytes {
				return out, &transferError{fmt.Errorf("body ended after %d bytes, min-bytes is %d", out.Bytes, minBytes), out.Bytes}
			}
			break
		}
		if readErr != nil {
			if stalled.Load() {
				return out, &transferError{fmt.Errorf("%w after %d bytes: nothing arrived for %d ms", errTransferStalled, out.Bytes, stall.Milliseconds()), out.Bytes}
			}
			return out, &transferError{fmt.Errorf("after %d bytes: %w", out.Bytes, readErr), out.Bytes}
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

// ProxyTransfer runs one transfer test through p, any status accepted, and
// returns how many body bytes arrived. The certificate is checked against the
// system roots, redirects are not followed.
func ProxyTransfer(ctx context.Context, p C.Proxy, target *url.URL, minBytes, maxBytes int64, stall time.Duration) (int64, error) {
	out, err := proxyTransfer(ctx, p, target, nil, minBytes, maxBytes, stall)
	return out.Bytes, err
}
