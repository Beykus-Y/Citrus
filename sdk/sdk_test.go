package sdk

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/eventbus"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/tunnel"
	tun "github.com/metacubex/sing-tun"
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

func TestNamedTUNRejectedBeforeStartAndReload(t *testing.T) {
	defer Stop()
	base := yamlFor(pickPort(t))
	for _, fd := range []string{"", ", file-descriptor: 123"} {
		bad := base + "listeners: [{name: extra, type: tun" + fd + "}]\n"
		for _, validate := range []func() error{func() error { return ValidateConfig(bad) }, func() error { return Start(bad, -1) }} {
			if err := validate(); err == nil || !strings.Contains(err.Error(), "named TUN") {
				t.Fatalf("unexpected result for named TUN: %v", err)
			}
		}
	}
	if err := Start(base, -1); err != nil {
		t.Fatal(err)
	}
	bad := base + "listeners: [{name: extra, type: tun, file-descriptor: 123}]\n"
	if err := UpdateConfig(bad); err == nil || State() != "running" {
		t.Fatal("bad live update not rejected before applying")
	}
	if err := Restart(bad, -1); err == nil || State() != "running" {
		t.Fatal("bad restart discarded running engine")
	}
}

func TestFailedTunDoesNotPublishReadyOrAdmitTraffic(t *testing.T) {
	defer Stop()
	mask, err := eventbus.ParseTypes(eventbus.TypeConfigReload)
	if err != nil {
		t.Fatal(err)
	}
	events := eventbus.Subscribe(mask, 8)
	defer events.Close()
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "unexpected")
	}))
	defer target.Close()
	port := pickPort(t)
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	conf := yamlFor(port) + "dns: {enable: true, nameserver: [127.0.0.1]}\ntun: {enable: true, mtu: 1500}\n"
	openErr := errors.New("injected TUN startup failure")
	called := false
	err = startWithDevice(conf, &packetDevice{}, func(_ LC.Tun, _ C.Tunnel, _ tun.Tun) (*sing_tun.Listener, error) {
		called = true
		if tunnel.Status() == tunnel.Running {
			t.Error("admitted external flows before open")
		}
		select {
		case e := <-events.C():
			t.Errorf("premature reload: %v", e)
		default:
		}
		if resp, e := client.Get(target.URL); e == nil {
			resp.Body.Close()
			// A bound proxy may report a local 502 when intake is closed.
			if resp.StatusCode < 400 {
				t.Errorf("proxy returned %d before TUN ready", resp.StatusCode)
			}
		}
		return nil, openErr
	})
	if !called || !errors.Is(err, openErr) || State() != "stopped" || hits.Load() != 0 {
		t.Fatalf("called=%v state=%s forwarded=%d err=%v", called, State(), hits.Load(), err)
	}
	select {
	case e := <-events.C():
		if r, ok := e.Data.(eventbus.ConfigReload); !ok || r.Status != eventbus.StatusError || !strings.Contains(r.Error, openErr.Error()) {
			t.Fatalf("reload: %#v", e)
		}
	default:
		t.Fatal("no failed reload event")
	}
}

func TestStopJoinsAdmittedWorkBeforeReleasingRoutes(t *testing.T) {
	defer Stop()
	if err := Start(yamlFor(pickPort(t)), -1); err != nil {
		t.Fatal(err)
	}
	// Model a worker paused just before it returns from a canceled request.
	left, right := net.Pipe()
	defer right.Close()
	bound, release := tunnel.Tunnel.BindTCPIngress(left, func() bool { return false })
	if bound == nil || release == nil {
		t.Fatal("worker was not admitted")
	}
	var once sync.Once
	finish := func() { once.Do(release) }
	defer finish()
	stopped := make(chan error, 1)
	go func() { stopped <- Stop() }()
	_ = right.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	if _, err := right.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("pending worker was not canceled: %v", err)
	}
	if tunnel.SnapshotRules().Proxies["DIRECT"] == nil {
		t.Fatal("routes released before worker exit")
	}
	select {
	case <-stopped:
		t.Fatal("Stop returned with an outstanding worker")
	default:
	}
	finish()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not finish after worker exited")
	}
	if len(tunnel.SnapshotRules().Proxies) != 0 {
		t.Fatal("stopped engine kept routes")
	}
}

func TestRestartClosesAcceptedHandshake(t *testing.T) {
	defer Stop()
	port := pickPort(t)
	conf := yamlFor(port)
	if err := Start(conf, -1); err != nil {
		t.Fatal(err)
	}
	connect := func() net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		// Negotiating a SOCKS5 method proves Accept and protocol parsing finished,
		// but no destination, tracked outbound or tunnel.HandleTCPConn exists yet.
		if _, err = c.Write([]byte{5, 1, 0}); err != nil {
			c.Close()
			t.Fatal(err)
		}
		var hello [2]byte
		if _, err = io.ReadFull(c, hello[:]); err != nil || hello != [2]byte{5, 0} {
			c.Close()
			t.Fatalf("SOCKS negotiation: %v, %v", hello, err)
		}
		return c
	}
	old := connect()
	defer old.Close()
	if err := Restart(conf, -1); err != nil {
		t.Fatal(err)
	}
	_ = old.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := old.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("old accepted socket not closed: %v", err)
	}
	fresh := connect()
	fresh.Close()
}

func TestEmbeddedNamedListenersMatchClientOnlyContract(t *testing.T) {
	defer Stop()
	for _, kind := range []string{"redir", "tproxy", "tunnel", "shadowsocks", "tuic", "trojan"} {
		conf := yamlFor(pickPort(t)) + "listeners: [{name: extra, type: " + kind + "}]\n"
		if err := ValidateConfig(conf); err == nil || !strings.Contains(err.Error(), "unsupported embedded listener type") {
			t.Fatalf("%s: %v", kind, err)
		}
	}
	for _, kind := range []string{"socks", "mixed", "http"} {
		conf := yamlFor(pickPort(t)) + fmt.Sprintf("listeners: [{name: extra, type: %s, listen: 127.0.0.1, port: %d}]\n", kind, pickPort(t))
		if err := ValidateConfig(conf); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
}

// Real concurrent TCP and UDP traffic through the same mixed listener, with a
// separate deterministic admitted-worker barrier on the config mutation.
// A reload must join the old generation before it even starts the parser.
func TestReloadQuiescesTrafficBeforeParsing(t *testing.T) {
	defer Stop()
	tcpServer, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpServer.Close()
	go func() {
		for {
			c, err := tcpServer.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	udpServer, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpServer.Close()
	go func() {
		var buf [1024]byte
		for {
			n, addr, err := udpServer.ReadFrom(buf[:])
			if err != nil {
				return
			}
			_, _ = udpServer.WriteTo(buf[:n], addr)
		}
	}()
	// Use a single shared port and real DNS/host lookups in both pathways,
	// then toggle the sniffer and host resolver while old flows are active.
	port := pickPort(t)
	conf := yamlFor(port)
	oldConfig := conf + "hosts: {reload.test: 127.0.0.1}\n"
	newConfig := conf + "hosts: {reload.test: 127.0.0.1, new.test: 127.0.0.1}\nsniffer: {enable: true, sniff: {HTTP: {ports: [80]}}}\n"
	if err := Start(oldConfig, -1); err != nil {
		t.Fatal(err)
	}
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)
	connect := func() net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		destination := fmt.Sprintf("reload.test:%d", tcpServer.Addr().(*net.TCPAddr).Port)
		if _, err := socks5.ClientHandshake(c, socks5.ParseAddr(destination), socks5.CmdConnect, nil); err != nil {
			c.Close()
			t.Fatal(err)
		}
		return c
	}
	tcp := connect()
	defer tcp.Close()
	udp, err := net.Dial("udp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	payload := []byte("reload-probe")
	destination := fmt.Sprintf("reload.test:%d", udpServer.LocalAddr().(*net.UDPAddr).Port)
	packet, err := socks5.EncodeUDPPacket(socks5.ParseAddr(destination), payload)
	if err != nil {
		t.Fatal(err)
	}
	tcpRound := func(c net.Conn) error {
		if _, err := c.Write(payload); err != nil {
			return err
		}
		buf := make([]byte, len(payload))
		_, err := io.ReadFull(c, buf)
		if err == nil && string(buf) != string(payload) {
			return fmt.Errorf("TCP echo: %q", buf)
		}
		return err
	}
	udpRound := func() error {
		_ = udp.SetDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := udp.Write(packet); err != nil {
			return err
		}
		var buf [1024]byte
		n, err := udp.Read(buf[:])
		if err != nil {
			return err
		}
		_, data, err := socks5.DecodeUDPPacket(buf[:n])
		if err == nil && string(data) != string(payload) {
			return fmt.Errorf("UDP echo: %q", data)
		}
		return err
	}
	requireUDP := func() {
		t.Helper()
		if err := udpRound(); err != nil {
			t.Fatalf("first UDP echo failed: %v", err)
		}
	}

	if err := tcpRound(tcp); err != nil {
		t.Fatal(err)
	}
	requireUDP()
	if err := UpdateConfig("not: [valid"); err == nil {
		t.Fatal("invalid YAML accepted")
	}
	if err := tcpRound(tcp); err != nil {
		t.Fatalf("malformed YAML interrupted an existing connection: %v", err)
	}
	done := make(chan struct{})
	var traffic sync.WaitGroup
	traffic.Add(2)
	go func() {
		defer traffic.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			if tcpRound(tcp) != nil {
				return
			}
		}
	}()
	go func() {
		defer traffic.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			_ = udpRound()
		}
	}()
	var stopOnce sync.Once
	stopTraffic := func() { stopOnce.Do(func() { close(done) }); traffic.Wait() }
	defer func() { tcp.Close(); stopTraffic() }()
	left, right := net.Pipe()
	defer right.Close()
	_, release := tunnel.Tunnel.BindTCPIngress(left, func() bool { return false })
	if release == nil {
		t.Fatal("barrier was not admitted")
	}
	var once sync.Once
	finish := func() { once.Do(release) }
	defer finish()
	oldHosts := resolver.DefaultHosts
	updated := make(chan error, 1)
	go func() { updated <- UpdateConfig(newConfig) }()
	_ = right.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	if _, err := right.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("reload did not cancel pending ingress: %v", err)
	}
	if resolver.DefaultHosts != oldHosts {
		t.Fatal("hosts replaced before worker exit")
	}
	select {
	case <-updated:
		t.Fatal("reload completed before an admitted worker exited")
	default:
	}
	finish()
	select {
	case err := <-updated:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reload failed to complete after admission drained")
	}
	stopTraffic()
	if _, ok := resolver.DefaultHosts.Search("new.test", false); !ok {
		t.Fatal("new host missing")
	}
	fresh := connect()
	defer fresh.Close()
	if err := tcpRound(fresh); err != nil {
		t.Fatal(err)
	}
	requireUDP()
	// Semantic parser failure must preserve the active resolver and reopen admission.
	invalid := fmt.Sprintf("mixed-port: %d\nrules:\n  - MATCH,nonexistent\n", port)
	if err := UpdateConfig(invalid); err == nil || State() != "running" {
		t.Fatalf("invalid reload discarded active state: %v", err)
	}
	if _, ok := resolver.DefaultHosts.Search("new.test", false); !ok {
		t.Fatal("invalid reload changed active hosts")
	}
	afterError := connect()
	defer afterError.Close()
	if err := tcpRound(afterError); err != nil {
		t.Fatal(err)
	}
	requireUDP()
}

// An idle blocking recv must not consume the first *fresh* datagram after
// ResetNetwork. Check every client UDP endpoint and never resend the probe.
func TestResetNetworkFirstDatagram(t *testing.T) {
	defer Stop()
	mixedPort, socksPort, namedPort := pickPort(t), pickPort(t), pickPort(t)
	for socksPort == mixedPort {
		socksPort = pickPort(t)
	}
	for namedPort == mixedPort || namedPort == socksPort {
		namedPort = pickPort(t)
	}
	conf := fmt.Sprintf("mode: rule\nlog-level: info\nmixed-port: %d\nsocks-port: %d\nlisteners: [{name: named, type: mixed, listen: 127.0.0.1, port: %d, udp: true}]\nrules: [\"MATCH,REJECT\"]\n", mixedPort, socksPort, namedPort)
	if err := Start(conf, -1); err != nil {
		t.Fatal(err)
	}
	for reset := 0; reset < 4; reset++ {
		// Confirm that the idle receive on every socket can route one datagram.
		if reset > 0 {
			if err := ResetNetwork(); err != nil {
				t.Fatal(err)
			}
		}
		for _, port := range []int{mixedPort, socksPort, namedPort} {
			probe := fmt.Sprintf("probe-%d-%d.example.test", reset, port)
			packet, err := socks5.EncodeUDPPacket(socks5.ParseAddr(probe+":4321"), []byte("loopback-test"))
			if err != nil {
				t.Fatal(err)
			}
			c, err := net.Dial("udp4", fmt.Sprintf("127.0.0.1:%d", port))
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Write(packet)
			c.Close()
			if err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(time.Second)
			for {
				logs, err := Logs()
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(logs, probe) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("first datagram after reset %d did not reach port %d", reset, port)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
}
