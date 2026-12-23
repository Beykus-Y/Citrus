package sdk

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "citrus-sdk-test")
	if err != nil {
		panic(err)
	}
	if err = Initialize(dir); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = Stop()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func pickPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
func yamlFor(port int) string {
	return fmt.Sprintf("mixed-port: %d\nmode: rule\nproxy-groups:\n  - name: choice\n    type: select\n    proxies: [DIRECT, REJECT]\nrules:\n  - MATCH,choice\n", port)
}

// A minimal file receives the upstream parser's implicit ExternalUIURL.
// Embedded mode must allow that default, but reject explicit controller/UI
// activation and custom UI download URLs.
func TestMinimalConfigDefaults(t *testing.T) {
	defer Stop()
	yaml := "mode: rule\nrules:\n  - MATCH,DIRECT\n"
	if err := ValidateConfig(yaml); err != nil {
		t.Fatal(err)
	}
	if err := Start(yaml, -1); err != nil {
		t.Fatal(err)
	}
	if State() != "running" {
		t.Fatal(State())
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	if err := ValidateConfig(yaml + "external-ui-url: https://example.invalid/ui.zip\n"); err == nil {
		t.Fatal("custom UI URL accepted")
	}
}

func TestLifecycleAndRealProxy(t *testing.T) {
	defer Stop()
	if State() != "stopped" {
		t.Fatal(State())
	}
	port := pickPort(t)
	conf := yamlFor(port)
	if err := ValidateConfig(conf); err != nil {
		t.Fatal(err)
	}
	if err := Start(conf, -1); err != nil {
		t.Fatal(err)
	}
	if State() != "running" {
		t.Fatal(State())
	}
	if err := Start(conf, -1); err == nil {
		t.Fatal("duplicate start accepted")
	}
	if err := Start(conf, -2); err == nil {
		t.Fatal("invalid fd accepted")
	}
	if err := ValidateConfig(conf); err == nil {
		t.Fatal("live standalone validation accepted")
	}
	if err := Restart(conf, -2); err == nil || State() != "running" {
		t.Fatal("invalid restart discarded running engine")
	}
	if err := SelectProxy("choice", "DIRECT"); err != nil {
		t.Fatal(err)
	}
	if err := SelectProxy("choice", "not-found"); err == nil {
		t.Fatal("invalid group selection accepted")
	}
	if err := SetMode("rule"); err != nil {
		t.Fatal(err)
	}
	if err := SetMode("wrong"); err == nil {
		t.Fatal("invalid routing mode accepted")
	}
	if data, err := Proxies(); err != nil || !strings.Contains(data, "choice") {
		t.Fatalf("proxies: %s %v", data, err)
	}
	if data, err := Rules(); err != nil || !strings.Contains(data, "choice") {
		t.Fatalf("rules: %s %v", data, err)
	}
	if _, err := Connections(); err != nil {
		t.Fatal(err)
	}
	if _, err := Traffic(); err != nil {
		t.Fatal(err)
	}
	if err := CloseConnection("missing"); err == nil {
		t.Fatal("unknown connection accepted")
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "powered-by-citrus") }))
	defer target.Close()
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	response, err := client.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(response.Body)
	response.Body.Close()
	tr.CloseIdleConnections()
	if err != nil || string(data) != "powered-by-citrus" {
		t.Fatalf("proxy data: %s %v", data, err)
	}
	if err := UpdateConfig("not: [valid"); err == nil || State() != "running" {
		t.Fatalf("invalid reload: %v %s", err, State())
	}
	if err := UpdateConfig(conf); err != nil {
		t.Fatal(err)
	}
	// No OS TUN exists in this test, so changing dormant TUN geometry
	// such as MTU is a valid configuration update.
	if err := UpdateConfig(conf + "tun: {enable: false, mtu: 1400}\n"); err != nil {
		t.Fatal(err)
	}
	if err := ResetNetwork(); err != nil {
		t.Fatal(err)
	}
	if err := Restart(conf, -1); err != nil {
		t.Fatal(err)
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	if State() != "stopped" {
		t.Fatal(State())
	}
	if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond); err == nil {
		conn.Close()
		t.Fatal("listener survived stop")
	}
	if err := Start(conf, -1); err != nil {
		t.Fatalf("second start after stop: %v", err)
	}
}

func TestFailedBindDoesNotReportRunning(t *testing.T) {
	defer Stop()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conf := yamlFor(listener.Addr().(*net.TCPAddr).Port)
	if err = Start(conf, -1); err == nil {
		t.Fatal("occupied port accepted")
	}
	if State() != "stopped" {
		t.Fatal(State())
	}
	// Reusing the same config after releasing a failed bind must succeed.
	listener.Close()
	if err = Start(conf, -1); err != nil {
		t.Fatal(err)
	}
}

func TestSDKRejectedUnsafeHostMutations(t *testing.T) {
	for _, conf := range []string{"iptables: {enable: true}", "ntp: {enable: true, write-to-system: true}", "external-controller: 0.0.0.0:9090", "tun: {enable: true, file-descriptor: 4}", "dns: {enable: true, listen: 0.0.0.0:53}"} {
		if err := ValidateConfig(conf); err == nil {
			t.Fatalf("accepted %q", conf)
		}
	}
	if err := Start("mode: rule", -2); err == nil {
		t.Fatal("invalid fd accepted")
	}
	if State() != "stopped" {
		t.Fatal(State())
	}
}

func TestConcurrentPublicReadAPIs(t *testing.T) {
	defer Stop()
	if err := Start("mode: rule\nrules:\n  - MATCH,DIRECT", -1); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if State() != "running" {
					t.Error("wrong state")
				}
				if _, err := Traffic(); err != nil {
					t.Error(err)
				}
				if _, err := Proxies(); err != nil {
					t.Error(err)
				}
				if _, err := Rules(); err != nil {
					t.Error(err)
				}
				if _, err := Logs(); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
}
