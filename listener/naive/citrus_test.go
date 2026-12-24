package naive

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/authevent"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/stretchr/testify/require"
)

// Citrus: what the Naive inbound shows to whoever is not its user.

// probes are CONNECTs that no user sends: a probe gets the answer of a
// request for a page the site does not have.
var probes = map[string]func(*http.Request){
	"no credentials":        func(r *http.Request) {},
	"origin credentials":    func(r *http.Request) { r.Header.Set("Authorization", basicAuth("alice:pass:word")) },
	"wrong password":        func(r *http.Request) { r.Header.Set("Proxy-Authorization", basicAuth("alice:wrong")) },
	"unknown user":          func(r *http.Request) { r.Header.Set("Proxy-Authorization", basicAuth("bob:pass:word")) },
	"malformed credentials": func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Basic !") },
	"duplicate credentials": func(r *http.Request) {
		r.Header.Add("Proxy-Authorization", basicAuth("alice:pass:word"))
		r.Header.Add("Proxy-Authorization", basicAuth("alice:pass:word"))
	},
}

func serve(l *Listener, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	l.ServeHTTP(w, r)
	return w
}

func TestNaiveProbeSeesTheSite(t *testing.T) {
	home := t.TempDir()
	old := C.Path.HomeDir()
	C.SetHomeDir(home)
	t.Cleanup(func() { C.SetHomeDir(old) })
	file := filepath.Join(home, "page.html")
	require.NoError(t, os.WriteFile(file, []byte("<html>maintenance</html>"), 0o600))

	for variant, page := range map[string]string{"404": "", "fallback-page": file} {
		t.Run(variant, func(t *testing.T) {
			site, err := sitePage(page)
			require.NoError(t, err)
			l := &Listener{config: testConfig(), users: testUsers(), site: site}
			missing := serve(l, httptest.NewRequest(http.MethodGet, "/missing", nil))
			require.Equal(t, http.StatusNotFound, missing.Code)
			for name, change := range probes {
				t.Run(name, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodConnect, "target.example:443", nil)
					req.Header.Set("Padding", "legacy")
					change(req)
					w := serve(l, req)
					require.Equal(t, missing.Code, w.Code)
					require.Equal(t, missing.Header(), w.Header())
					require.Equal(t, missing.Body.String(), w.Body.String())
				})
			}
			root := serve(l, httptest.NewRequest(http.MethodGet, "/", nil))
			if page == "" {
				require.Equal(t, http.StatusNotFound, root.Code)
			} else {
				require.Equal(t, http.StatusOK, root.Code)
				require.Equal(t, "<html>maintenance</html>", root.Body.String())
			}
		})
	}
}

// An HTTP/1 request with a body that never comes, a CONNECT without
// credentials among them, is answered at once and the connection closed.
func TestNaiveSiteDoesNotWaitForBody(t *testing.T) {
	for name, request := range map[string]string{
		"POST":    "POST / HTTP/1.1\r\nHost: proxy.example\r\nContent-Length: 100\r\n\r\n",
		"CONNECT": "CONNECT target.example:443 HTTP/1.1\r\nHost: target.example:443\r\nContent-Length: 5\r\n\r\n",
		"chunked": "POST / HTTP/1.1\r\nHost: proxy.example\r\nTransfer-Encoding: chunked\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, c := startPipe(t, testConfig(), nil)
			_, err := io.WriteString(c, request)
			require.NoError(t, err)
			r := bufio.NewReader(c)
			res, err := http.ReadResponse(r, nil)
			require.NoError(t, err)
			require.Equal(t, http.StatusNotFound, res.StatusCode)
			require.True(t, res.Close)
			require.Empty(t, res.Header.Get("Proxy-Authenticate"))
			_, _ = io.Copy(io.Discard, res.Body)
			_, err = r.ReadByte()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestNaiveAuthEvents(t *testing.T) {
	events := make(chan authevent.Event, 16)
	authevent.SetHandler(func(e authevent.Event) { events <- e })
	t.Cleanup(func() { authevent.SetHandler(nil) })

	l := &Listener{config: testConfig(), users: testUsers(), handler: nil}
	local := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 8443}
	request := func(method string, change func(*http.Request)) {
		req := httptest.NewRequest(method, "target.example:443", nil)
		req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, net.Addr(local)))
		change(req)
		serve(l, req)
	}
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		reason string
	}{
		{"no credentials", probes["no credentials"], authevent.ReasonNoCredentials},
		{"origin credentials", probes["origin credentials"], authevent.ReasonNoCredentials},
		{"wrong password", probes["wrong password"], authevent.ReasonWrongCredentials},
		{"unknown user", probes["unknown user"], authevent.ReasonWrongCredentials},
		{"malformed credentials", probes["malformed credentials"], authevent.ReasonWrongCredentials},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request(http.MethodConnect, tc.change)
			select {
			case e := <-events:
				require.Equal(t, authevent.Event{Protocol: "naive", Local: local.String(), Remote: "192.0.2.1:1234",
					Reason: tc.reason, Method: http.MethodConnect}, e)
			case <-time.After(5 * time.Second):
				t.Fatal("no auth event")
			}
		})
	}

	// A visit to the site is no login.
	request(http.MethodGet, func(r *http.Request) { r.URL.Path = "/"; r.Host = "proxy.example" })
	select {
	case e := <-events:
		t.Fatalf("an auth event for a page: %+v", e)
	case <-time.After(100 * time.Millisecond):
	}
}
