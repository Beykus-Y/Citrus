package route

// GET /proxies/{name}/transfer: a delay test that also reads the body.
//
// The test itself is adapter.Transfer.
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
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

const (
	// transferMaxBytes bounds the body read: max-bytes and its default.
	transferMaxBytes = adapter.TransferMaxBytes
	// transferMaxTimeout bounds the whole test.
	transferMaxTimeout = 60 * time.Second
)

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
	stall := adapter.TransferDefaultStall
	if v := query.Get("stall"); v != "" {
		ms, err := strconv.ParseInt(v, 10, 64)
		stall = time.Duration(ms) * time.Millisecond
		if err != nil || stall < adapter.TransferMinStall || stall > timeout {
			bad("stall must be %d ms to the timeout", adapter.TransferMinStall.Milliseconds())
			return
		}
	}

	proxy := r.Context().Value(CtxKeyProxy).(C.Proxy)
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	out, err := adapter.Transfer(ctx, proxy, target, adapter.TransferOptions{Expected: expected, MinBytes: minBytes, MaxBytes: maxBytes, Stall: stall})
	if err == nil {
		render.JSON(w, r, out)
		return
	}
	var got int64
	var te *adapter.TransferError
	if errors.As(err, &te) {
		got = te.Bytes
	}
	reason := transferFailure(err)
	status, message := http.StatusServiceUnavailable, reason
	if ctx.Err() != nil && !errors.Is(err, adapter.ErrTransferStalled) {
		status, message = http.StatusGatewayTimeout, fmt.Sprintf("transfer test timed out after %d ms: %s", timeoutMS, reason)
	}
	log.Debugln("Transfer test for %s failed: %s", proxy.Name(), message)
	render.Status(r, status)
	body := render.M{"message": message, "bytes": got}
	if out.Stage != "" {
		body["stage"] = out.Stage
	}
	render.JSON(w, r, body)
}

var urlInFailure = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`)

// transferFailure is the text of err without the addresses in it: that of the
// request and that of a redirect can carry tokens, and the text goes to the log.
func transferFailure(err error) string {
	var urlErr *url.Error
	for errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	text := err.Error()
	if strings.Contains(text, "failed to parse Location header") {
		return "failed to parse Location header" // it is quoted, whatever it holds
	}
	if i := strings.Index(text, "malformed MIME header"); i >= 0 {
		text = text[:i] + "malformed MIME header" // the same
	}
	return urlInFailure.ReplaceAllString(text, "<url>")
}

// ProxyTransfer runs one transfer test through p, any status accepted, and
// returns how many body bytes arrived. The certificate is checked against the
// system roots, redirects are not followed.
func ProxyTransfer(ctx context.Context, p C.Proxy, target *url.URL, minBytes, maxBytes int64, stall time.Duration) (int64, error) {
	out, err := adapter.Transfer(ctx, p, target, adapter.TransferOptions{MinBytes: minBytes, MaxBytes: maxBytes, Stall: stall})
	return out.Bytes, err
}
