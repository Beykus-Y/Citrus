package sdk

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEmbeddedControllerHandlers(t *testing.T) {
	var update atomic.Bool
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rules" {
			fmt.Fprintln(w, "payload:\n  - example.org")
			if update.Load() {
				fmt.Fprintln(w, "  - example.net")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer source.Close()

	conf := fmt.Sprintf(`mode: rule
proxy-groups:
  - name: "choice/a+b"
    type: select
    proxies: [DIRECT, REJECT]
rule-providers:
  control-test:
    type: http
    behavior: domain
    proxy: DIRECT
    url: %q
    path: ./control-test-rules.yaml
rules:
  - RULE-SET,control-test,DIRECT
  - MATCH,choice/a+b
`, source.URL+"/rules")
	if err := Start(conf, -1); err != nil {
		t.Fatal(err)
	}
	defer Stop()
	if err := SelectProxy("choice/a+b", "REJECT"); err != nil {
		t.Fatal(err)
	}
	proxy, err := Control("GET", "/proxies/"+url.PathEscape("choice/a+b"), "")
	if err != nil || !strings.Contains(proxy, `"now":"REJECT"`) {
		t.Fatalf("native selector response: %s (%v)", proxy, err)
	}
	probe, err := Control("GET", "/proxies/DIRECT/delay?timeout=3000&expected=204&detail=1&url="+url.QueryEscape(source.URL), "")
	var delay struct{ Delay uint16 }
	if err != nil || json.Unmarshal([]byte(probe), &delay) != nil || delay.Delay == 0 {
		t.Fatalf("native delay response: %q (%v)", probe, err)
	}
	providers, err := Control("GET", "/providers/rules", "")
	if err != nil || !strings.Contains(providers, `"ruleCount":1`) {
		t.Fatalf("initial native rule provider: %q (%v)", providers, err)
	}
	update.Store(true)
	if body, err := Control("PUT", "/providers/rules/control-test", ""); err != nil || body != "" {
		t.Fatalf("native provider update: %q (%v)", body, err)
	}
	providers, err = Control("GET", "/providers/rules", "")
	if err != nil || !strings.Contains(providers, `"ruleCount":2`) {
		t.Fatalf("updated native rule provider: %q (%v)", providers, err)
	}
	for _, request := range [][2]string{
		{"GET", "https://example.invalid/proxies"},
		{"PUT", "/configs"},
		{"GET", "/storage"},
		{"POST", "/restart"},
		{"POST", "/proxies/DIRECT/desync/udp-probe"},
		{"GET", "/traffic"},
	} {
		if _, err := Control(request[0], request[1], ""); err == nil {
			t.Fatalf("unexpected control access: %v", request)
		}
	}
}

func TestEmbeddedControllerStream(t *testing.T) {
	if err := Start("mode: direct\nlog-level: silent\n", -1); err != nil {
		t.Fatal(err)
	}
	defer Stop()
	stream, err := OpenControlStream("/traffic")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	type result struct {
		record string
		err    error
	}
	read := func(s *ControlStream) <-chan result {
		ch := make(chan result, 1)
		go func() {
			line, err := s.Next()
			ch <- result{line, err}
		}()
		return ch
	}
	select {
	case frame := <-read(stream):
		if frame.err != nil || !json.Valid([]byte(frame.record)) || !strings.Contains(frame.record, `"upTotal":`) {
			t.Fatalf("native traffic frame: %+v", frame)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("native traffic stream stalled")
	}
	logs, err := OpenControlStream("/logs?level=debug")
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	ended := read(logs)
	logs.Close() // interrupt an idle native stream even without any log event
	select {
	case frame := <-ended:
		if frame.record != "" || frame.err != nil {
			t.Fatalf("closed idle reader: %+v", frame)
		}
	case <-time.After(time.Second):
		t.Fatal("closing idle logs stream did not unblock reader")
	}
}
