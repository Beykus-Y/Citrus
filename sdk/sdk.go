// Package sdk provides an in-process client API to Citrus. Citrus owns
// process-global routing, DNS and listener state, so only one configuration
// can be active in a process. Do not mix this package with independent hub/
// executor calls. All public operations are serialized; socket callbacks must
// not reenter this package.
package sdk

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/profile/cachefile"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/listener/socks"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
	"github.com/metacubex/sing-tun"
)

var (
	mu           sync.Mutex
	home         string
	configActive *config.Config
	requestedTun LC.Tun
	activeTun    *sing_tun.Listener
	externalTun  bool
	protector    SocketProtector
)

const maxConfigBytes = 16 << 20

// Initialize selects an application-private persistent directory. A process
// must use the same path for its lifetime (the upstream cache is a singleton).
func Initialize(homeDir string) error {
	mu.Lock()
	defer mu.Unlock()
	if strings.TrimSpace(homeDir) == "" {
		return errors.New("home directory is required")
	}
	absolute, err := filepath.Abs(homeDir)
	if err != nil {
		return err
	}
	if home != "" {
		if absolute != home {
			return errors.New("Citrus is already initialized with another home directory")
		}
		return nil
	}
	if err = os.MkdirAll(absolute, 0700); err != nil {
		return fmt.Errorf("create Citrus home: %w", err)
	}
	C.SetHomeDir(absolute)
	C.SetConfig(filepath.Join(absolute, "config.yaml"))
	home = absolute
	tunnel.OnSuspend()
	return nil
}

func Version() string { return C.Version }
func State() string {
	mu.Lock()
	defer mu.Unlock()
	if home == "" {
		return "uninitialized"
	}
	if configActive == nil {
		return "stopped"
	}
	return "running"
}

func requireInit() error {
	if home == "" {
		return errors.New("initialize Citrus first")
	}
	return nil
}
func requireRunning() error {
	if configActive == nil {
		return errors.New("Citrus is not running")
	}
	return nil
}

// parseConfig validates with the actual Citrus parser. It may read or fetch
// configured rule/geodata assets. Server-only/global host mutations are not
// supported by the embedded client API; the standalone executable is unchanged.
func parseConfig(yaml string) (*config.Config, error) {
	return parseConfigBefore(yaml, nil)
}

func parseConfigBefore(yaml string, beforeParse func()) (*config.Config, error) {
	if err := requireInit(); err != nil {
		return nil, err
	}
	if len(yaml) == 0 || len(yaml) > maxConfigBytes {
		return nil, errors.New("YAML must contain 1..16777216 bytes")
	}
	raw, err := config.UnmarshalRawConfig([]byte(yaml))
	if err != nil {
		return nil, err
	}
	if raw.Tun.FileDescriptor != 0 {
		return nil, errors.New("pass the platform TUN descriptor in Start, not YAML")
	}
	for _, listener := range raw.Listeners {
		switch listener["type"] {
		case "http", "socks", "mixed": // same client endpoints as the top-level ports
		case "tun":
			return nil, errors.New("named TUN listeners are not supported in embedded mode; use the top-level tun and platform SDK")
		default:
			return nil, fmt.Errorf("unsupported embedded listener type %v: only http, socks and mixed client listeners are supported", listener["type"])
		}
	}
	// The upstream parser supplies a non-empty default UI download URL even
	// when the YAML omits the entire controller. It is harmless in embedded
	// mode (ApplyEmbeddedConfig never starts the UI updater). Reject only an
	// actual controller/UI configuration or a custom UI download URL.
	customUIURL := raw.ExternalUIURL != "" && raw.ExternalUIURL != config.DefaultRawConfig().ExternalUIURL
	if raw.ExternalController != "" || raw.ExternalControllerTLS != "" || raw.ExternalControllerUnix != "" || raw.ExternalControllerPipe != "" || raw.ExternalDohServer != "" || raw.ExternalUI != "" || customUIURL {
		return nil, errors.New("embedded mode does not start the external controller or UI; use the SDK API")
	}
	if raw.GeoAutoUpdate {
		return nil, errors.New("the embedding application must manage geodata updates; geo-auto-update is unsupported")
	}
	if raw.IPTables.Enable || raw.NTP.WriteToSystem {
		return nil, errors.New("embedded mode forbids host iptables and system clock changes")
	}
	if raw.DNS.Listen != "" {
		return nil, errors.New("embedded mode uses the internal DNS resolver and TUN DNS hijack; dns.listen is not supported")
	}
	if raw.RedirPort != 0 || raw.TProxyPort != 0 || raw.ShadowSocksConfig != "" || raw.TuicServer.Enable || len(raw.Tunnels) > 0 {
		return nil, errors.New("standalone transparent/server listeners are not supported by the embedded client API")
	}
	for _, port := range []int{raw.Port, raw.SocksPort, raw.MixedPort} {
		if port < 0 || port > 65535 {
			return nil, errors.New("port must be 0..65535")
		}
	}
	// The parser temporarily applies general settings and installs TLS roots.
	// Reinstall active roots even after a valid candidate has been parsed.
	defer func() {
		if configActive != nil {
			ca.SwapRoots(configActive.TLS.Roots)
		} else {
			ca.SwapRoots(nil)
		}
	}()
	if beforeParse != nil {
		beforeParse()
	}
	// The full parser can fetch geodata. Give its DNS work a temporary
	// generation while external admissions remain suspended, and join it
	// before applying (or rejecting) this candidate.
	tunnel.BeginEmbeddedFlows()
	defer func() {
		tunnel.EndEmbeddedFlows()
		tunnel.WaitEmbeddedFlows()
		resolver.ResetEmbeddedConnections()
	}()
	cfg, err := config.ParseRawConfig(raw)
	if err != nil {
		return nil, err
	}
	cfg.General.Tun.Sort()
	return cfg, nil
}

// ValidateConfig runs the full core parser without opening listeners. The
// parser temporarily changes process-global defaults; do not validate an
// unrelated candidate while traffic is running. UpdateConfig is the explicit
// live-reload operation.
func ValidateConfig(yaml string) error {
	mu.Lock()
	defer mu.Unlock()
	if configActive != nil {
		return errors.New("stop Citrus before standalone validation; use UpdateConfig for live reload")
	}
	cfg, err := parseConfig(yaml)
	if err == nil {
		closeCandidate(cfg)
	}
	return err
}

func closeCandidate(cfg *config.Config) {
	for _, provider := range cfg.Providers {
		if c, ok := provider.(io.Closer); ok {
			_ = c.Close()
		}
	}
	for _, provider := range cfg.RuleProviders {
		if c, ok := provider.(io.Closer); ok {
			_ = c.Close()
		}
	}
	for _, proxy := range cfg.Proxies {
		_ = proxy.Close()
	}
}

// Start applies YAML and starts the network engine. A nonnegative descriptor
// is a borrowed raw-IP TUN supplied by the app; the SDK duplicates it. Pass
// -1 for no supplied FD (desktop native TUN can be enabled in YAML).
func Start(yaml string, tunFD int32) error {
	mu.Lock()
	defer mu.Unlock()
	if configActive != nil {
		return errors.New("Citrus already running; use UpdateConfig or Restart")
	}
	cfg, err := parseConfig(yaml)
	if err != nil {
		return err
	}
	return startFDLocked(cfg, tunFD)
}

// Start helper for iOS packet-flow and Android borrowed descriptors.
// Takes ownership of device even if parsing or startup fails.
func startWithDevice(yaml string, device tun.Tun, open func(LC.Tun, C.Tunnel, tun.Tun) (*sing_tun.Listener, error)) error {
	mu.Lock()
	defer mu.Unlock()
	if configActive != nil {
		_ = device.Close()
		return errors.New("Citrus already running")
	}
	if runtime.GOOS == "android" && protector == nil {
		_ = device.Close()
		return errors.New("Android VPN requires SetSocketProtector before starting packet flow")
	}
	cfg, err := parseConfig(yaml)
	if err != nil {
		_ = device.Close()
		return err
	}
	return startDeviceLocked(cfg, device, open)
}

func prepareFDLocked(cfg *config.Config, fd int32) (tun.Tun, error) {
	if fd < -1 {
		return nil, errors.New("invalid TUN descriptor")
	}
	if fd >= 0 {
		if !cfg.General.Tun.Enable {
			return nil, errors.New("platform TUN requires tun.enable: true")
		}
		if !cfg.DNS.Enable {
			return nil, errors.New("platform TUN requires dns.enable: true")
		}
		if runtime.GOOS == "android" && protector == nil {
			return nil, errors.New("Android VPN requires SetSocketProtector before Start")
		}
		return newFDDevice(fd)
	}
	if cfg.General.Tun.Enable {
		if runtime.GOOS == "android" {
			return nil, errors.New("Android TUN requires a VpnService file descriptor")
		}
		if runtime.GOOS == "ios" {
			return nil, errors.New("iOS TUN requires StartPacketFlow")
		}
	}
	return nil, nil
}

func startFDLocked(cfg *config.Config, fd int32) error {
	device, err := prepareFDLocked(cfg, fd)
	if err != nil {
		closeCandidate(cfg)
		return err
	}
	if device != nil {
		return startDeviceLocked(cfg, device, sing_tun.NewWithDevice)
	}
	return startLocked(cfg, nil, nil)
}

func startDeviceLocked(cfg *config.Config, device tun.Tun, open func(LC.Tun, C.Tunnel, tun.Tun) (*sing_tun.Listener, error)) error {
	if !cfg.General.Tun.Enable {
		closeCandidate(cfg)
		_ = device.Close()
		return errors.New("platform TUN requires tun.enable: true")
	}
	if !cfg.DNS.Enable {
		closeCandidate(cfg)
		_ = device.Close()
		return errors.New("platform TUN requires dns.enable: true")
	}
	return startLocked(cfg, device, open)
}

func startLocked(cfg *config.Config, device tun.Tun, open func(LC.Tun, C.Tunnel, tun.Tun) (*sing_tun.Listener, error)) error {
	options := cfg.General.Tun
	requestedTun = options
	externalTun = device != nil
	if device != nil {
		if c, ok := device.(interface{ configureTun(*LC.Tun) error }); ok {
			if err := c.configureTun(&options); err != nil {
				_ = device.Close()
				closeCandidate(cfg)
				return err
			}
		}
		options.AutoRoute = false
		options.AutoDetectInterface = false
		options.AutoRedirect = false
		options.FileDescriptor = 0
		options.Stack = C.TunMips
		options.GSO = false
		options.RecvMsgX = false
		options.SendMsgX = false
	}
	// TUN creation is owned by this package to propagate actual errors; the
	// executable path keeps its existing lifecycle completely unchanged.
	cfg.General.Tun = LC.Tun{}
	startLogCapture()
	statistic.DefaultManager.ResetStatistic()
	configActive = cfg
	tunnel.BeginEmbeddedFlows()
	// Keep external intake suspended (only internal provider loads can run)
	// until the entire configuration, including the host device, is ready.
	err := executor.ApplyEmbeddedConfig(cfg, func() error {
		if !options.Enable {
			return nil
		}
		var l *sing_tun.Listener
		var err error
		if device != nil {
			l, err = open(options, tunnel.Tunnel, device)
		} else {
			l, err = sing_tun.New(options, tunnel.Tunnel)
		}
		if err != nil {
			return fmt.Errorf("start TUN: %w", err)
		}
		activeTun = l
		return nil
	})
	if err != nil {
		if device != nil {
			_ = device.Close()
		}
		return errors.Join(err, stopLocked())
	}
	return nil
}

// quiesceLocked closes admission and joins every admitted flow before a
// parser or reload mutates the core's process-global routing/DNS defaults.
// The host TUN and TCP listener endpoints stay bound. UDP sockets rotate
// on the same address to discard old receives without losing a fresh packet.
func quiesceLocked() {
	tunnel.OnSuspend()
	tunnel.EndEmbeddedFlows()
	socks.PauseEmbeddedUDP()
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool { _ = c.Close(); return true })
	tunnel.WaitEmbeddedFlows()
	resolver.ResetEmbeddedConnections()
}

// UpdateConfig preserves the old configuration on validation failures.
// Once full parsing starts, active flows may be closed even on a rejected
// candidate. TUN geometry is immutable across reload.
func UpdateConfig(yaml string) (err error) {
	mu.Lock()
	defer mu.Unlock()
	if err := requireRunning(); err != nil {
		return err
	}
	paused := false
	defer func() {
		if paused && configActive != nil {
			err = errors.Join(err, resumeLocked())
		}
	}()
	cfg, err := parseConfigBefore(yaml, func() {
		quiesceLocked()
		paused = true
	})
	if err != nil {
		return err
	}
	if cfg.General.Tun.Enable != requestedTun.Enable || (requestedTun.Enable && !cfg.General.Tun.Equal(requestedTun)) {
		closeCandidate(cfg)
		return errors.New("TUN geometry changed; stop and restart the platform VPN")
	}
	if externalTun && !cfg.DNS.Enable {
		closeCandidate(cfg)
		return errors.New("cannot disable internal DNS while TUN is active")
	}
	old := configActive
	cfg.General.Tun = LC.Tun{}
	configActive = cfg
	// Internal provider loads need a fresh run; external admission remains suspended.
	tunnel.BeginEmbeddedFlows()
	paused = false
	if err = executor.ApplyEmbeddedConfig(cfg, socks.ResumeEmbeddedUDP); err != nil {
		closeCandidate(old)
		return errors.Join(err, stopLocked())
	}
	// Close previous provider jobs after a successful swap; existing connections
	// may be closed by adapter cleanup and are never migrated to another route.
	closeCandidate(old)
	if activeTun != nil {
		activeTun.OnReload()
	}
	return nil
}

// Restart validates before replacing the engine (full parsing may interrupt active flows).
// The caller must pass a live FD again
// if using external Android VPN. On iOS use Stop then StartPacketFlow.
func Restart(yaml string, tunFD int32) (err error) {
	mu.Lock()
	defer mu.Unlock()
	paused := false
	defer func() {
		if paused && configActive != nil {
			err = errors.Join(err, resumeLocked())
		}
	}()
	cfg, err := parseConfigBefore(yaml, func() {
		if configActive != nil {
			quiesceLocked()
			paused = true
		}
	})
	if err != nil {
		return err
	}
	// Check platform requirements and duplicate the new FD before stopping
	// the old engine. Failure therefore does not discard a live tunnel.
	device, err := prepareFDLocked(cfg, tunFD)
	if err != nil {
		closeCandidate(cfg)
		return err
	}
	paused = false
	if err = stopLocked(); err != nil {
		if device != nil {
			_ = device.Close()
		}
		closeCandidate(cfg)
		return err
	}
	if device != nil {
		return startDeviceLocked(cfg, device, sing_tun.NewWithDevice)
	}
	return startLocked(cfg, nil, nil)
}

func Stop() error { mu.Lock(); defer mu.Unlock(); return stopLocked() }

func stopLocked() error {
	if configActive == nil {
		return nil
	}
	// Stop intake before closing any tracked connection or provider.
	tunnel.OnSuspend()
	tunnel.EndEmbeddedFlows()
	var errs []error
	if activeTun != nil {
		errs = append(errs, activeTun.Close())
		activeTun = nil
	}
	errs = append(errs, executor.StopEmbedded())
	configActive = nil
	requestedTun = LC.Tun{}
	externalTun = false
	ca.SwapRoots(nil)
	stopLogCapture()
	return errors.Join(errs...)
}

// ResetNetwork invalidates interface/DNS connection caches and closes tracked
// flows. New flows use the host's current network; existing ones may reconnect.
func ResetNetwork() error {
	mu.Lock()
	defer mu.Unlock()
	if err := requireRunning(); err != nil {
		return err
	}
	quiesceLocked()
	iface.FlushCache()
	return resumeLocked()
}

func resumeLocked() error {
	tunnel.BeginEmbeddedFlows()
	if err := socks.ResumeEmbeddedUDP(); err != nil {
		return errors.Join(fmt.Errorf("resume UDP listeners: %w", err), stopLocked())
	}
	tunnel.OnRunning()
	return nil
}

func jsonText(v any) (string, error) { b, err := json.Marshal(v); return string(b), err }

func Proxies() (string, error) {
	mu.Lock()
	defer mu.Unlock()
	if err := requireRunning(); err != nil {
		return "", err
	}
	return jsonText(map[string]any{"proxies": tunnel.Proxies()})
}

func Rules() (string, error) {
	mu.Lock()
	defer mu.Unlock()
	if err := requireRunning(); err != nil {
		return "", err
	}
	rules := make([]map[string]any, 0)
	for i, r := range tunnel.Rules() {
		rules = append(rules, map[string]any{"index": i, "type": r.RuleType().String(), "payload": r.Payload(), "proxy": r.Adapter()})
	}
	return jsonText(map[string]any{"rules": rules})
}

func Connections() (string, error) {
	mu.Lock()
	defer mu.Unlock()
	if err := requireRunning(); err != nil {
		return "", err
	}
	snap := statistic.DefaultManager.Snapshot()
	if snap.Connections == nil {
		snap.Connections = []*statistic.TrackerInfo{}
	}
	return jsonText(snap)
}

func Traffic() (string, error) {
	mu.Lock()
	defer mu.Unlock()
	if err := requireRunning(); err != nil {
		return "", err
	}
	up, down := statistic.DefaultManager.Now()
	totalUp, totalDown := statistic.DefaultManager.Total()
	return jsonText(map[string]int64{"up": up, "down": down, "uploadTotal": totalUp, "downloadTotal": totalDown})
}

func SelectProxy(group, proxy string) error {
	mu.Lock()
	defer mu.Unlock()
	if err := requireRunning(); err != nil {
		return err
	}
	g, ok := tunnel.Proxies()[group]
	if !ok {
		return fmt.Errorf("group %q not found", group)
	}
	s, ok := g.Adapter().(outboundgroup.SelectAble)
	if !ok {
		return fmt.Errorf("%q is not selectable", group)
	}
	if err := s.Set(proxy); err != nil {
		return err
	}
	cachefile.Cache().SetSelected(group, proxy)
	return nil
}

func SetMode(mode string) error {
	mu.Lock()
	defer mu.Unlock()
	if err := requireRunning(); err != nil {
		return err
	}
	var parsed tunnel.TunnelMode
	if err := parsed.UnmarshalText([]byte(mode)); err != nil {
		return err
	}
	tunnel.SetMode(parsed)
	return nil
}

func CloseConnection(id string) error {
	mu.Lock()
	defer mu.Unlock()
	if err := requireRunning(); err != nil {
		return err
	}
	c := statistic.DefaultManager.Get(id)
	if c == nil {
		return fmt.Errorf("connection %q not found", id)
	}
	return c.Close()
}
