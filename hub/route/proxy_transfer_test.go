package route

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/tls"
)

// transferServer serves https://www.example.com/ locally over HTTP/2: size bytes
// of body, of which only freezeAfter are sent before the handler blocks
// (0 = never), the way a network that freezes a connection behaves.
func transferServer(t *testing.T, status, size, freezeAfter int) (*routeTestProxy, func()) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := &x509.Certificate{SerialNumber: big.NewInt(43), Subject: pkix.Name{CommonName: "local-transfer-test"}, DNSNames: []string{"www.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err = ca.AddCertificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Accept-Encoding") != "identity" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		w.WriteHeader(status)
		body := []byte(strings.Repeat("x", size))
		if freezeAfter > 0 && freezeAfter < size {
			_, _ = w.Write(body[:freezeAfter])
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		_, _ = w.Write(body)
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	proxy := &routeTestProxy{name: "desync-sites", kind: C.Direct, address: server.Listener.Addr().String()}
	return proxy, func() { close(release); server.Close(); ca.ResetCertificate() }
}

func callTransfer(t *testing.T, proxy C.Proxy, query string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/transfer?"+query, nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, proxy))
	w := httptest.NewRecorder()
	getProxyTransfer(w, req)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
	}
	return w.Code, body
}

func transferQuery(kv ...string) string {
	q := url.Values{"url": {"https://www.example.com/login"}, "timeout": {"5000"}, "expected": {"200-299"}}
	for i := 0; i+1 < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	return q.Encode()
}

func TestProxyTransferReadsMinBytesOverHTTP2(t *testing.T) {
	proxy, done := transferServer(t, 200, 72<<10, 0)
	defer done()
	code, body := callTransfer(t, proxy, transferQuery("min-bytes", "32768", "max-bytes", "32768"))
	if code != 200 || body["bytes"] != float64(32768) || body["protocol"] != "HTTP/2.0" || body["status"] != float64(200) {
		t.Fatalf("HTTP %d %v", code, body)
	}
	if body["delay"].(float64) < 1 || body["elapsed"].(float64) < body["delay"].(float64) {
		t.Fatalf("timings %v", body)
	}
	// Without max-bytes the whole body (up to 1 MiB) is read.
	code, body = callTransfer(t, proxy, transferQuery())
	if code != 200 || body["bytes"] != float64(72<<10) {
		t.Fatalf("whole body: HTTP %d %v", code, body)
	}
	// max-bytes alone stops early; a body ending before it passes.
	code, body = callTransfer(t, proxy, transferQuery("max-bytes", "65536"))
	if code != 200 || body["bytes"] != float64(65536) {
		t.Fatalf("max-bytes: HTTP %d %v", code, body)
	}
	code, body = callTransfer(t, proxy, transferQuery("max-bytes", "1048576"))
	if code != 200 || body["bytes"] != float64(72<<10) {
		t.Fatalf("body shorter than max-bytes: HTTP %d %v", code, body)
	}
}

func TestProxyTransferReportsAFrozenConnection(t *testing.T) {
	proxy, done := transferServer(t, 200, 72<<10, 16<<10)
	defer done()
	start := time.Now()
	code, body := callTransfer(t, proxy, transferQuery("min-bytes", "32768", "stall", "300"))
	if code != 503 || body["bytes"] != float64(16<<10) || !strings.Contains(body["message"].(string), "stalled after 16384 bytes") {
		t.Fatalf("frozen connection: HTTP %d %v", code, body)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("the stall was not detected before the timeout")
	}
	// The delay test's view of the same server: headers arrive, so it passes.
	// Here a frozen body below min-bytes 0 still fails: the body never ends.
	code, _ = callTransfer(t, proxy, transferQuery("stall", "300"))
	if code != 503 {
		t.Fatalf("frozen whole-body read passed: HTTP %d", code)
	}
}

func TestProxyTransferRejectsShortBodiesAndStatuses(t *testing.T) {
	proxy, done := transferServer(t, 200, 1<<10, 0)
	defer done()
	code, body := callTransfer(t, proxy, transferQuery("min-bytes", "32768"))
	if code != 503 || body["bytes"] != float64(1<<10) || !strings.Contains(body["message"].(string), "min-bytes is 32768") {
		t.Fatalf("short body: HTTP %d %v", code, body)
	}
	blocked, done2 := transferServer(t, 403, 64<<10, 0)
	defer done2()
	code, body = callTransfer(t, blocked, transferQuery("min-bytes", "32768"))
	if code != 503 || !strings.Contains(body["message"].(string), "HTTP 403") {
		t.Fatalf("error page: HTTP %d %v", code, body)
	}
}

func TestProxyTransferTimesOut(t *testing.T) {
	proxy, done := transferServer(t, 200, 72<<10, 16<<10)
	defer done()
	// The default stall (3 s) is longer than the timeout: the deadline wins.
	code, body := callTransfer(t, proxy, transferQuery("min-bytes", "32768", "timeout", "300"))
	if code != 504 || body["bytes"] != float64(16<<10) || !strings.Contains(body["message"].(string), "timed out after 300 ms") {
		t.Fatalf("HTTP %d %v", code, body)
	}
}

func TestProxyTransferValidatesQuery(t *testing.T) {
	proxy := &routeTestProxy{name: "desync-sites", kind: C.Direct, address: "127.0.0.1:1"}
	for _, q := range []string{
		transferQuery("url", "http://www.example.com/"),
		transferQuery("url", "/relative"),
		transferQuery("timeout", "0"),
		transferQuery("timeout", "60001"),
		transferQuery("min-bytes", "-1"),
		transferQuery("min-bytes", "1048577"),
		transferQuery("max-bytes", "0"),
		transferQuery("max-bytes", "1048577"),
		transferQuery("min-bytes", "40000", "max-bytes", "32768"),
		transferQuery("stall", "50"),
		transferQuery("stall", "6000"),
		transferQuery("expected", "x"),
	} {
		if code, body := callTransfer(t, proxy, q); code != 400 {
			t.Errorf("%s: HTTP %d %v", q, code, body)
		}
	}
}

// ProxyTransfer is the same test for a caller in the process: any status
// passes, the bytes come back.
func TestProxyTransferExport(t *testing.T) {
	proxy, done := transferServer(t, 403, 40<<10, 0)
	defer done()
	target, err := url.Parse("https://www.example.com/login")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	n, err := ProxyTransfer(ctx, proxy, target, 32<<10, 32<<10, time.Second)
	if err != nil || n != 32<<10 {
		t.Fatalf("%d bytes: %v", n, err)
	}
	if n, err = ProxyTransfer(ctx, proxy, target, 64<<10, 64<<10, time.Second); err == nil || n != 40<<10 {
		t.Fatalf("a short body passed: %d bytes, %v", n, err)
	}
}
