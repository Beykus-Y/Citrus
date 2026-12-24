package sdk

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/dns"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"
)

func reviewRules(url, file string) string {
	return fmt.Sprintf("mode: rule\nrule-providers:\n  fixture:\n    type: http\n    behavior: domain\n    path: ./%s\n    url: %q\n    interval: 60\nrules:\n  - RULE-SET,fixture,DIRECT\n  - MATCH,DIRECT\n", file, url)
}
func TestUnavailableRuleProviderIsNonfatal(t *testing.T) {
	defer Stop()
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	yaml := reviewRules(server.URL, "missing-providers/review-nonfatal.yaml")
	if err := Start(yaml, -1); err != nil {
		t.Fatal(err)
	}
	if err := UpdateConfig(yaml); err != nil || State() != "running" {
		t.Fatalf("reload: %s %v", State(), err)
	}
	limit := time.Now().Add(time.Second)
	for time.Now().Before(limit) {
		s, _ := Logs()
		if strings.Contains(s, "initial rule provider fixture error") {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("failed provider not logged")
}
func TestStopCancelsPendingProviderStart(t *testing.T) {
	defer Stop()
	received := make(chan struct{}, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case received <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	started := make(chan error, 1)
	go func() { started <- Start(reviewRules(server.URL, "missing-providers/cancel-start.yaml"), -1) }()
	select {
	case <-received:
	case e := <-started:
		t.Fatalf("Start returned early: %v", e)
	case <-time.After(4 * time.Second):
		t.Fatal("provider request never arrived")
	}
	state := make(chan string, 1)
	go func() { state <- State() }()
	select {
	case s := <-state:
		if s != "starting" {
			t.Fatal(s)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("State blocked on provider")
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	if err := <-started; !errors.Is(err, context.Canceled) {
		t.Fatalf("Start=%v", err)
	}
	if State() != "stopped" {
		t.Fatal(State())
	}
}
func TestHungFlowFailsClosedAndCanRetryStop(t *testing.T) {
	defer Stop()
	if err := Start("mode: direct", -1); err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer right.Close()
	finish, _ := tunnel.TrackTCPIngress(left, func() bool { return false })
	if finish == nil {
		t.Fatal("flow not registered")
	}
	err := ResetNetwork()
	state := State()
	finish()
	if !errors.Is(err, context.DeadlineExceeded) || state != "stopping" {
		t.Fatalf("%s %v", state, err)
	}
	if err := Stop(); err != nil || State() != "stopped" {
		t.Fatal(State(), err)
	}
}
func TestAndroidRejectsParsedSystemDNS(t *testing.T) {
	sys := []dns.NameServer{{Net: "system"}}
	for _, d := range []config.DNS{{NameServer: sys}, {Fallback: sys}, {DefaultNameserver: sys}, {ProxyServerNameserver: sys}, {DirectNameServer: sys}, {NameServerPolicy: []dns.Policy{{NameServers: sys}}}, {ProxyServerPolicy: []dns.Policy{{NameServers: sys}}}} {
		if err := checkAndroidDNS(&d); err == nil {
			t.Fatal("accepted implicit Android system DNS")
		}
	}
	if err := checkAndroidDNS(&config.DNS{NameServer: []dns.NameServer{{Net: "udp", Addr: "192.0.2.1:53"}}}); err != nil {
		t.Fatal(err)
	}
}
func TestSilentDoesNotExposeDestinations(t *testing.T) {
	defer Stop()
	if err := Start("log-level: silent\nmode: direct", -1); err != nil {
		t.Fatal(err)
	}
	log.Errorln("review-fixture.example:443")
	// The observable's input is unbuffered. Deliver a second item, then join
	// the subscriber via Stop, so a delayed capture cannot hide a leak.
	log.Errorln("review-fixture-barrier")
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	logMu.Lock()
	defer logMu.Unlock()
	for _, e := range logEntries {
		if strings.Contains(e.Payload, "review-fixture") {
			t.Fatal("silent event was retained", e.Payload)
		}
	}
}
func TestPacketFlowIPv6BeforeUplinkIPv6(t *testing.T) {
	d := &packetDevice{}
	defer d.Close()
	tunnel := LC.Tun{Inet4Address: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}}
	v6 := []netip.Prefix{netip.MustParsePrefix("fdfe:1234::1/126")}
	if err := preservePacketIPv6("ios", true, nil, &tunnel); err == nil {
		t.Fatal("empty IPv6 config accepted")
	}
	if err := preservePacketIPv6("ios", true, v6, &tunnel); err != nil {
		t.Fatal(err)
	}
	if err := d.configureTun(&tunnel); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.settings, "::/0") || !strings.Contains(d.settings, "fdfe:1234::1/126") {
		t.Fatal(d.settings)
	}
}

func TestStopAndReloadCancelIdleNativeControl(t *testing.T) {
	for _, op := range []string{"stop", "reload"} {
		t.Run(op, func(t *testing.T) {
			defer Stop()
			const yaml = "mode: direct\nlog-level: silent\n"
			if err := Start(yaml, -1); err != nil {
				t.Fatal(err)
			}
			stream, err := OpenControlStream("/logs?level=debug")
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			read := make(chan error, 1)
			go func() {
				s, e := stream.Next()
				if e == nil && s != "" {
					e = fmt.Errorf("private log unexpectedly delivered: %q", s)
				}
				read <- e
			}()
			log.Errorln("not-visible-when-silent.example")
			if op == "stop" {
				err = Stop()
			} else {
				err = UpdateConfig(yaml)
			}
			if err != nil {
				t.Fatal(err)
			}
			select {
			case e := <-read:
				if e != nil {
					t.Fatal(e)
				}
			case <-time.After(time.Second):
				t.Fatal("old subscription still waiting after " + op)
			}
		})
	}
}
