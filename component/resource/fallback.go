package resource

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	URL "net/url"
	"strings"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
)

const (
	// MaxFallbackURLs caps the fallback-urls of a provider.
	MaxFallbackURLs = 8

	// fallbackBudget bounds one read over all addresses, as a multiple of the
	// timeout of a single download. The main address may use one whole
	// timeout; the rest is shared by the fallback addresses still to be tried,
	// so one that hangs cannot keep the last one from being tried.
	fallbackBudget = 3
)

// errHTMLPage is an answer that is a web page: a login or block page sent
// with status 200, which a text rule list would otherwise take for rules.
var errHTMLPage = errors.New("the answer is an HTML page")

// ParseFallbackURLs checks the fallback-urls of a provider: http and https
// addresses, at most MaxFallbackURLs. Repeats, of the main url too, are
// dropped. Errors do not quote the address, which may hold a token.
func ParseFallbackURLs(main string, urls []string) ([]string, error) {
	var out []string
	seen := map[string]bool{main: true}
	for i, raw := range urls {
		raw = strings.TrimSpace(raw)
		u, err := URL.Parse(raw)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, fmt.Errorf("fallback-urls: entry %d is not an http or https address", i+1)
		}
		if seen[raw] {
			continue
		}
		seen[raw] = true
		out = append(out, raw)
	}
	if len(out) > MaxFallbackURLs {
		return nil, fmt.Errorf("fallback-urls: %d addresses, the limit is %d", len(out), MaxFallbackURLs)
	}
	return out, nil
}

// SetFallbackURLs gives the vehicle of a provider (its name goes to the log)
// addresses to try in order when the main one fails; call it before the first
// read. They only replace the address: path, proxy, size-limit and the
// redirect checks are the same for all.
func (h *HTTPVehicle) SetFallbackURLs(provider string, urls []string) {
	h.name, h.fallbackURLs = provider, urls
}

// HasFallback reports whether the vehicle has fallback addresses.
func (h *HTTPVehicle) HasFallback() bool {
	return len(h.fallbackURLs) > 0
}

// ReadAccepted downloads from the first address that works: one that answers
// with a success status and a complete body that accept takes. accept gets
// what Read returns; for an unchanged resource (304) that is no body and
// oldHash.
func (h *HTTPVehicle) ReadAccepted(ctx context.Context, oldHash utils.HashType, accept func(buf []byte, hash utils.HashType) error) ([]byte, utils.HashType, error) {
	urls := append([]string{h.url}, h.fallbackURLs...)
	deadline := time.Now().Add(fallbackBudget * h.timeout)
	var errs []error
	for i, url := range urls {
		timeout := h.timeout
		if i > 0 {
			if share := time.Until(deadline) / time.Duration(len(urls)-i); share < timeout {
				timeout = share
			}
		}
		buf, hash, resp, err := h.readURL(ctx, url, h.headerFor(url), oldHash, timeout)
		if err == nil && looksLikeHTML(buf) {
			err = errHTMLPage
		}
		if err == nil {
			err = accept(buf, hash)
		}
		if err == nil {
			// Only the answer that is used may set the subscription info.
			if h.inRead != nil {
				h.inRead(resp)
			}
			if i > 0 {
				log.Infoln("[Provider] %s: loaded from fallback address %d (%s)", h.name, i, urlOrigin(url))
			}
			return buf, hash, nil
		}
		err = redactURLs(err)
		errs = append(errs, fmt.Errorf("%s: %w", urlOrigin(url), err))
		if ctx.Err() != nil { // the provider was closed
			break
		}
		if i+1 < len(urls) {
			log.Warnln("[Provider] %s: %s failed: %s; trying %s", h.name, urlOrigin(url), err, urlOrigin(urls[i+1]))
		}
	}
	return nil, utils.HashType{}, fmt.Errorf("no address worked: %w", joinErrors(errs))
}

// headerFor returns the configured headers for a request to url. Like
// net/http on a redirect, it does not hand the credentials meant for the main
// address to another host or to plain http.
func (h *HTTPVehicle) headerFor(url string) http.Header {
	if url == h.url || urlOrigin(url) == urlOrigin(h.url) {
		return h.header
	}
	header := make(http.Header, len(h.header))
	for k, v := range h.header {
		switch http.CanonicalHeaderKey(k) {
		case "Authorization", "Proxy-Authorization", "Cookie":
		default:
			header[k] = v
		}
	}
	return header
}

func looksLikeHTML(buf []byte) bool {
	buf = bytes.TrimSpace(bytes.TrimPrefix(buf, []byte("\xef\xbb\xbf")))
	if len(buf) > 14 {
		buf = buf[:14]
	}
	buf = bytes.ToLower(buf)
	return bytes.HasPrefix(buf, []byte("<!doctype html")) || bytes.HasPrefix(buf, []byte("<html"))
}

// joinErrors is errors.Join on one line.
func joinErrors(errs []error) error {
	texts := make([]string, len(errs))
	for i, err := range errs {
		texts[i] = err.Error()
	}
	return &redactedError{text: strings.Join(texts, "; "), err: errors.Join(errs...)}
}
