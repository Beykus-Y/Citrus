package naive

// Citrus: whoever is not a user of the Naive inbound meets the site, never
// a proxy. Naive clients (NaiveProxy, naiveproxy-go) put their credentials
// in the first CONNECT and do not wait for a 407, so a CONNECT without
// valid ones is answered as any other request that is not a user's tunnel:
// the fallback-page, or a 404. It is reported to authevent. Plain HTTP,
// where the credentials cross the network readable, takes allow-insecure,
// as VLESS, Trojan and AnyTLS do.

import (
	"errors"
	"net"
	"time"

	"github.com/metacubex/mihomo/component/authevent"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/fallback"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
)

// sitePage is what a request that is not a user's tunnel gets: the page of
// fallback-page at "/" (and a 404 elsewhere), or a 404.
func sitePage(file string) (http.Handler, error) {
	if file == "" {
		return http.NotFoundHandler(), nil
	}
	return fallback.Page(file)
}

// checkPlaintext refuses an inbound without TLS unless allow-insecure is
// set, for a TLS front on a trusted network.
func checkPlaintext(config LC.NaiveServer, tls bool) error {
	if tls {
		return nil
	}
	if !config.AllowInsecure {
		return errors.New("naive: TLS is required: set certificate and private-key, or allow-insecure: true behind a trusted TLS front")
	}
	log.Warnln("[Naive] %s: allow-insecure serves plain HTTP: user passwords cross the network readable", config.Listen)
	return nil
}

// serveSite answers r as the site does.
func (l *Listener) serveSite(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor == 1 && r.ContentLength != 0 {
		// Do not wait for a body that a probe may never send, and do not
		// read what follows as the next request.
		w.Header().Set("Connection", "close")
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
	}
	if l.site == nil {
		http.NotFound(w, r)
		return
	}
	l.site.ServeHTTP(w, r)
}

// rejectConnect reports a CONNECT whose credentials failed and answers it
// as the site does.
func (l *Listener) rejectConnect(w http.ResponseWriter, r *http.Request) {
	if authevent.Enabled() {
		reason := authevent.ReasonNoCredentials
		if len(r.Header.Values("Proxy-Authorization")) != 0 {
			reason = authevent.ReasonWrongCredentials
		}
		local := ""
		if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && addr != nil {
			local = addr.String()
		}
		authevent.Emit(authevent.Event{Protocol: "naive", Local: local, Remote: r.RemoteAddr, Reason: reason, Method: r.Method})
	}
	l.serveSite(w, r)
}
