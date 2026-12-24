package naive

import (
	"crypto/subtle"
	"net"
	"strings"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/httputils"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/listener/inbounduser"
	"github.com/metacubex/mihomo/transport/socks5"

	"github.com/metacubex/http"
)

func (l *Listener) authenticate(r *http.Request) (*inbounduser.Entry, bool) {
	values := r.Header.Values("Proxy-Authorization")
	if len(values) != 1 {
		return nil, false
	}
	// BasicAuth reads Authorization. Keep proxy credentials separate from
	// the origin's Authorization header and authenticate each stream.
	auth := http.Request{Header: http.Header{"Authorization": values}}
	user, password, ok := auth.BasicAuth()
	if !ok {
		return nil, false
	}
	entry, ok := l.users.Lookup(user)
	if !ok || subtle.ConstantTimeCompare([]byte(password), []byte(entry.Secret())) != 1 {
		return nil, false
	}
	return entry, true
}

func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// NaiveProxy fetches the proxy home page before opening a tunnel.
	// These requests do not carry credentials or select a destination.
	// Citrus: they get the site, fallback-page or a 404 (citrus.go).
	if r.Method != http.MethodConnect {
		l.serveSite(w, r)
		return
	}
	// Citrus: so does a CONNECT without valid credentials, before anything
	// else about it is answered. Naive clients send them with the request,
	// so no 407 tells a probe that a proxy listens here.
	user, ok := l.authenticate(r)
	if !ok {
		l.rejectConnect(w, r)
		return
	}
	rc := http.NewResponseController(w)
	if r.ProtoMajor == 1 && r.ContentLength != 0 {
		// HTTP/1 tunnel data follows the headers directly. Do not let the
		// server wait for a request body while rejecting this request.
		w.Header().Set("Connection", "close")
		_ = rc.SetReadDeadline(time.Now())
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.URL.Scheme != "" || r.URL.Path != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil ||
		len(r.TransferEncoding) != 0 || r.ContentLength > 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// HTTP/2 and HTTP/3 pass CONNECT's :authority through without URL parsing.
	target := socks5.ParseAddr(r.Host)
	if target == nil || target[0] == socks5.AtypDomainName && (target[1] == 0 || strings.ContainsAny(r.Host, "[] \t/\\?#@")) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	padded, ok := negotiatePadding(r.Header, w.Header())
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Without HTTP/2, the client uses a synthetic CONNECT for its preamble.
	if r.ProtoMajor == 1 && r.Host == "preamble:0" {
		w.Header().Set("Connection", "close")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return
	}

	// Flush the CONNECT response before routing. A fast-open client can
	// already have sent the first bytes along with its request headers.
	var conn net.Conn
	if r.ProtoMajor == 1 {
		header := w.Header()
		raw, rw, err := rc.Hijack()
		if err != nil {
			return
		}
		defer raw.Close()
		if !l.track(raw) {
			return
		}
		defer l.untrack(raw)
		// Citrus: the tunnel ends when its user is removed or re-keyed.
		release, ok := l.users.Bind(user, raw)
		if !ok {
			return
		}
		defer release()
		// Write an unframed 200 and retain any buffered tunnel bytes.
		_, _ = rw.WriteString("HTTP/1.1 200 OK\r\n")
		if err := header.Write(rw); err != nil {
			return
		}
		_, _ = rw.WriteString("\r\n")
		if err := rw.Flush(); err != nil {
			return
		}
		conn = N.WarpConnWithBioReader(raw, rw.Reader)
	} else {
		stream := &streamConn{ReadCloser: r.Body, writer: w, controller: rc}
		httputils.SetAddrFromRequest(&stream.NetAddr, r)
		// Citrus: as above. One connection may carry the tunnels of several
		// users, so it is the stream that ends.
		release, ok := l.users.Bind(user, streamAborter{stream})
		if !ok {
			clear(w.Header())
			l.rejectConnect(w, r)
			return
		}
		defer release()
		defer stream.closeWrapper()
		w.WriteHeader(http.StatusOK)
		if err := rc.Flush(); err != nil {
			return
		}
		conn = stream
	}
	if padded {
		conn = &paddingConn{Conn: conn}
	}
	// Apply sniffing deadlines to the decoded tunnel. A native HTTP/2
	// read timeout permanently closes the request body.
	conn = N.NewDeadlineConn(conn)
	l.handler.HandleSocket(target, conn, inbound.WithInUser(user.Name()))
}

func (l *Listener) track(conn net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hijacked == nil {
		return false
	}
	l.hijacked[conn] = struct{}{}
	return true
}

func (l *Listener) untrack(conn net.Conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hijacked, conn)
}
