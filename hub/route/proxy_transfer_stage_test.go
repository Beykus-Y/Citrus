package route

import (
	"encoding/pem"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

// A failure says whether the proxy itself did not connect or the target gave no
// good answer through it: only then is another target worth a try.
func TestProxyTransferFailureStage(t *testing.T) {
	frozen, done := transferServer(t, 200, 72<<10, 16<<10)
	code, body := callTransfer(t, frozen, transferQuery("stall", "300"))
	if code != 503 || body["stage"] != "request" || body["bytes"] != float64(16<<10) {
		t.Errorf("frozen: HTTP %d %v", code, body)
	}
	code, body = callTransfer(t, frozen, transferQuery("url", "https://other.example/"))
	if code != 503 || body["stage"] != "request" {
		t.Errorf("certificate: HTTP %d %v", code, body)
	}
	code, body = callTransfer(t, frozen, transferQuery("url", "http://www.example.com/"))
	if _, ok := body["stage"]; code != 400 || ok {
		t.Errorf("bad request: HTTP %d %v", code, body)
	}
	done()

	complete, done := transferServer(t, 200, 8<<10, 0)
	defer done()
	code, body = callTransfer(t, complete, transferQuery("expected", "204"))
	if code != 503 || body["stage"] != "request" {
		t.Errorf("status: HTTP %d %v", code, body)
	}
	code, body = callTransfer(t, complete, transferQuery())
	if _, ok := body["stage"]; code != 200 || ok || len(body) != 5 {
		t.Errorf("success: HTTP %d %v", code, body)
	}

	down := &routeTestProxy{name: "down", kind: C.Direct, address: "127.0.0.1:1"}
	code, body = callTransfer(t, down, transferQuery())
	if code == 200 || body["stage"] != "dial" || body["message"] == "" {
		t.Errorf("proxy down: HTTP %d %v", code, body)
	}
}

// The addresses of the request and of a redirect can carry tokens.
func TestProxyTransferFailureHidesAddresses(t *testing.T) {
	const secret = "SECRET987654"
	hidden := func(proxy C.Proxy, target string) {
		t.Helper()
		_, body := callTransfer(t, proxy, transferQuery("url", target))
		text, _ := body["message"].(string)
		if text == "" || strings.Contains(text, secret) || strings.Contains(text, "://") {
			t.Errorf("message: %q", text)
		}
	}

	for _, location := range []string{
		"https://host.example/cb?token=" + secret + "\x7f",
		"/cb%zz?token=" + secret,
		"https://host.example:" + secret + "/cb",
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header()["Location"] = []string{location}
			w.WriteHeader(http.StatusFound)
		}))
		if err := ca.AddCertificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))); err != nil {
			t.Fatal(err)
		}
		proxy := &routeTestProxy{name: "redirect", kind: C.Direct, address: server.Listener.Addr().String()}
		hidden(proxy, "https://127.0.0.1/start?q="+secret)
		ca.ResetCertificate()
		server.Close()
	}

	hidden(&routeTestProxy{name: "down", kind: C.Direct, address: "127.0.0.1:1"}, "https://www.example.com/login?token="+secret)
}
