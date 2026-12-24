package route

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/metrics"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/ntp"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/cors"
	"github.com/metacubex/chi/middleware"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/tls"
)

var (
	uiPath = ""

	// serverMu guards the servers below and applied.
	serverMu   sync.Mutex
	applied    *appliedConfig
	httpServer *http.Server
	tlsServer  *http.Server
	unixServer *http.Server
	pipeServer *http.Server

	embedMode = false
)

func SetEmbedMode(embed bool) {
	embedMode = embed
}

type Traffic struct {
	Up        int64 `json:"up"`
	Down      int64 `json:"down"`
	UpTotal   int64 `json:"upTotal"`
	DownTotal int64 `json:"downTotal"`
}

type Memory struct {
	Inuse   uint64 `json:"inuse"`
	OSLimit uint64 `json:"oslimit"` // the Go runtime memory limit, 0 when unlimited
}

type Config struct {
	Addr           string
	TLSAddr        string
	UnixAddr       string
	PipeAddr       string
	RoutingMark    int
	Secret         string
	Certificate    string
	PrivateKey     string
	ClientAuthType string
	ClientAuthCert string
	EchKey         string
	DohServer      string
	IsDebug        bool
	Cors           Cors
	// AllowInsecure explicitly enables legacy unauthenticated TCP controllers
	// and remote plaintext HTTP carrying a bearer secret. It also turns off the
	// browser guard of a controller without a secret.
	AllowInsecure             bool
	AllowLegacyWebSocketToken bool
}

// appliedConfig is what ReCreateServer last applied.
type appliedConfig struct {
	cfg    Config
	uiPath string
}

type Cors struct {
	AllowOrigins        []string
	AllowPrivateNetwork bool
}

func (c Cors) Apply(r chi.Router) {
	r.Use(cors.New(cors.Options{
		AllowedOrigins:      c.AllowOrigins,
		AllowedMethods:      []string{"GET", "POST", "PUT", "PATCH", "DELETE"},
		AllowedHeaders:      []string{"Content-Type", "Authorization"},
		AllowPrivateNetwork: c.AllowPrivateNetwork,
		MaxAge:              300,
	}).Handler)
}

// ReCreateServer applies the controller configuration. The listeners are
// rebuilt only when something in it changed (or the ui path did): then every
// transport restarts with the new secret, TLS, address and CORS policy, and the
// open websocket streams, authorized by the old settings, are closed. An
// unchanged configuration leaves the listeners and their clients alone.
func ReCreateServer(cfg *Config) {
	serverMu.Lock()
	defer serverMu.Unlock()

	state := appliedConfig{cfg: *cfg, uiPath: uiPath}
	if applied != nil && reflect.DeepEqual(*applied, state) {
		return
	}
	if applied != nil {
		log.Infoln("External controller settings changed, restarting the controller listeners")
	}
	applied = &state
	if cfg.Secret != "" && cfg.AllowLegacyWebSocketToken {
		log.Warnln("External controller accepts its main secret in WebSocket URLs for legacy compatibility; migrate to POST /auth/ws-ticket")
	}

	closeStreams()
	ok := start(cfg)
	ok = startTLS(cfg) && ok
	ok = startUnix(cfg) && ok
	if inbound.SupportNamedPipe {
		ok = startPipe(cfg) && ok
	}
	if !ok {
		// A listener that failed (port busy, certificate not readable yet)
		// is retried by the next reload, even with the same settings.
		applied = nil
	}
}

func SetUIPath(path string) {
	uiPath = C.Path.Resolve(path)
}

func router(isDebug bool, secret string, dohServer string, cors Cors, legacyWebSocketToken ...bool) *chi.Mux {
	r := chi.NewRouter()
	cors.Apply(r)
	r.Get("/healthz", healthAuth(secret, probe(metrics.Live)))
	r.Get("/readyz", healthAuth(secret, probe(metrics.Ready)))
	r.Group(func(r chi.Router) {
		if secret != "" {
			auth := newControllerAuth(secret, len(legacyWebSocketToken) > 0 && legacyWebSocketToken[0])
			r.Use(auth.middleware)
			r.Post("/auth/ws-ticket", auth.issueTicket)
		}
		if isDebug {
			r.Mount("/debug", func() http.Handler {
				r := chi.NewRouter()
				r.Put("/gc", func(w http.ResponseWriter, r *http.Request) {
					debug.FreeOSMemory()
				})
				handler := middleware.Profiler
				r.Mount("/", handler())
				return r
			}())
		}
		r.Get("/", hello)
		mountControlRoutes(r, false)
		r.Get("/traffic/users", trafficUsers)
		r.Mount("/limits", limitsRouter())
		r.Get("/memory", memory)
		r.Get("/metrics", getMetrics)
		r.Get("/version", version)
		r.Mount("/configs", configRouter())
		r.Mount("/inbounds", inboundRouter())
		r.Mount("/cache", cacheRouter())
		r.Mount("/dns", dnsRouter())
		r.Mount("/storage", storageRouter())
		if !embedMode { // disallow restart in embed mode
			r.Mount("/restart", restartRouter())
		}
		r.Mount("/upgrade", upgradeRouter())
		addExternalRouters(r)

	})

	if uiPath != "" {
		r.Group(func(r chi.Router) {
			fs := http.StripPrefix("/ui", http.FileServer(http.Dir(uiPath)))
			r.Get("/ui", http.RedirectHandler("/ui/", http.StatusTemporaryRedirect).ServeHTTP)
			r.Get("/ui/*", func(w http.ResponseWriter, r *http.Request) {
				fs.ServeHTTP(w, r)
			})
		})
	}
	if len(dohServer) > 0 && dohServer[0] == '/' {
		r.Mount(dohServer, dohRouter())
	}

	return r
}

// newHandler builds the controller handler of the local transports (unix
// socket and namedpipe). Every listener enforces the configured secret.
func newHandler(cfg *Config) http.Handler {
	return router(cfg.IsDebug, cfg.Secret, cfg.DohServer, cfg.Cors, cfg.AllowLegacyWebSocketToken)
}

// newNetworkHandler builds the handler of the tcp and tls listeners: the
// local handler behind the browser guard of a controller without a secret.
func newNetworkHandler(cfg *Config) http.Handler {
	h := newHandler(cfg)
	if cfg.Secret == "" && !cfg.AllowInsecure {
		h = browserGuard(h, cfg.Cors.AllowOrigins, cfg.DohServer)
	}
	return h
}

func start(cfg *Config) bool {
	// first stop existing server
	if httpServer != nil {
		_ = httpServer.Close()
		httpServer = nil
	}

	// handle addr
	if len(cfg.Addr) > 0 {
		if err := cfg.checkTCP(); err != nil {
			log.Errorln("External controller refused: %s", err)
			return false
		}
		if cfg.AllowInsecure {
			log.Warnln("External controller %s uses the explicit insecure compatibility mode; bearer credentials may travel in clear text and a secretless listener grants the full API", cfg.Addr)
		}
		lc := inbound.NewListenConfig()
		lc.SetRouteMark(cfg.RoutingMark)
		l, err := lc.Listen(context.Background(), "tcp", cfg.Addr)
		if err != nil {
			log.Errorln("External controller listen error: %s", err)
			return false
		}
		log.Infoln("RESTful API listening at: %s", l.Addr().String())

		server := newServer(newNetworkHandler(cfg))
		httpServer = server
		go serve(server, l, "External controller serve error: %s")
	}
	return true
}

func startTLS(cfg *Config) bool {
	// first stop existing server
	if tlsServer != nil {
		_ = tlsServer.Close()
		tlsServer = nil
	}

	// handle tlsAddr
	if len(cfg.TLSAddr) > 0 {
		if err := cfg.checkTLS(); err != nil {
			log.Errorln("External controller refused: %s", err)
			return false
		}
		certLoader, err := ca.NewTLSKeyPairLoader(cfg.Certificate, cfg.PrivateKey)
		if err != nil {
			log.Errorln("External controller tls listen error: %s", err)
			return false
		}

		tlsConfig := &tls.Config{Time: ntp.Now, MinVersion: tls.VersionTLS12}
		tlsConfig.NextProtos = []string{"h2", "http/1.1"}
		tlsConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certLoader()
		}
		tlsConfig.ClientAuth = ca.ClientAuthTypeFromString(cfg.ClientAuthType)
		if len(cfg.ClientAuthCert) > 0 {
			if tlsConfig.ClientAuth == tls.NoClientCert {
				tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
			}
		}
		if tlsConfig.ClientAuth == tls.VerifyClientCertIfGiven || tlsConfig.ClientAuth == tls.RequireAndVerifyClientCert {
			pool, err := ca.LoadCertificates(cfg.ClientAuthCert)
			if err != nil {
				log.Errorln("External controller tls listen error: %s", err)
				return false
			}
			tlsConfig.ClientCAs = pool
		}

		if cfg.EchKey != "" {
			err = ech.LoadECHKey(cfg.EchKey, tlsConfig)
			if err != nil {
				log.Errorln("External controller tls serve error: %s", err)
				return false
			}
		}

		lc := inbound.NewListenConfig()
		lc.SetRouteMark(cfg.RoutingMark)
		l, err := lc.Listen(context.Background(), "tcp", cfg.TLSAddr)
		if err != nil {
			log.Errorln("External controller tls listen error: %s", err)
			return false
		}
		log.Infoln("RESTful API tls listening at: %s", l.Addr().String())

		server := newServer(newNetworkHandler(cfg))
		tlsServer = server
		go serve(server, tls.NewListener(l, tlsConfig), "External controller tls serve error: %s")
	}
	return true
}

func startUnix(cfg *Config) bool {
	// first stop existing server
	if unixServer != nil {
		_ = unixServer.Close()
		unixServer = nil
	}

	// handle addr
	if len(cfg.UnixAddr) > 0 {
		addr := C.Path.Resolve(cfg.UnixAddr)

		dir := filepath.Dir(addr)
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				log.Errorln("External controller unix listen error: %s", err)
				return false
			}
		}

		// https://devblogs.microsoft.com/commandline/af_unix-comes-to-windows/
		//
		// Note: As mentioned above in the ‘security’ section, when a socket binds a socket to a valid pathname address,
		// a socket file is created within the filesystem. On Linux, the application is expected to unlink
		// (see the notes section in the man page for AF_UNIX) before any other socket can be bound to the same address.
		// The same applies to Windows unix sockets, except that, DeleteFile (or any other file delete API)
		// should be used to delete the socket file prior to calling bind with the same path.
		_ = syscall.Unlink(addr)

		// Only the user the core runs as may connect, see listenUnix.
		l, err := listenUnix(addr)
		if err != nil {
			log.Errorln("External controller unix listen error: %s", err)
			return false
		}
		log.Infoln("RESTful API unix listening at: %s", l.Addr().String())

		server := newServer(newHandler(cfg))
		unixServer = server
		go serve(server, l, "External controller unix serve error: %s")
	}
	return true
}

func startPipe(cfg *Config) bool {
	// first stop existing server
	if pipeServer != nil {
		_ = pipeServer.Close()
		pipeServer = nil
	}

	// handle addr
	if len(cfg.PipeAddr) > 0 {
		if !strings.HasPrefix(cfg.PipeAddr, "\\\\.\\pipe\\") { // windows namedpipe must start with "\\.\pipe\"
			log.Errorln("External controller pipe listen error: windows namedpipe must start with \"\\\\.\\pipe\\\"")
			return false
		}

		l, err := inbound.ListenNamedPipe(cfg.PipeAddr)
		if err != nil {
			log.Errorln("External controller pipe listen error: %s", err)
			return false
		}
		log.Infoln("RESTful API pipe listening at: %s", l.Addr().String())

		server := newServer(newHandler(cfg))
		pipeServer = server
		go serve(server, l, "External controller pipe serve error: %s")
	}
	return true
}

func safeEqual(a, b string) bool {
	aBuf := utils.ImmutableBytesFromString(a)
	bBuf := utils.ImmutableBytesFromString(b)
	return subtle.ConstantTimeCompare(aBuf, bBuf) == 1
}

func hello(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, render.M{"hello": "citrus"})
}

// TrafficSnapshot is shared by the streaming handler and in-process callers.
func TrafficSnapshot() Traffic {
	t := statistic.DefaultManager
	up, down := t.Now()
	upTotal, downTotal := t.Total()
	return Traffic{Up: up, Down: down, UpTotal: upTotal, DownTotal: downTotal}
}

func traffic(w http.ResponseWriter, r *http.Request) {
	var wsConn net.Conn
	if r.Header.Get("Upgrade") == "websocket" {
		var err error
		wsConn, _, err = wsUpgrade(r, w)
		if err != nil {
			return
		}
		defer untrackStream(wsConn)
	}

	if wsConn == nil {
		w.Header().Set("Content-Type", "application/json")
		render.Status(r, http.StatusOK)
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	buf := &bytes.Buffer{}
	var err error
	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
		}
		buf.Reset()
		if err := json.NewEncoder(buf).Encode(TrafficSnapshot()); err != nil {
			break
		}

		if wsConn == nil {
			_, err = w.Write(buf.Bytes())
			w.(http.Flusher).Flush()
		} else {
			err = wsWriteServerText(wsConn, buf.Bytes())
		}

		if err != nil {
			break
		}
	}
}

func memory(w http.ResponseWriter, r *http.Request) {
	var wsConn net.Conn
	if r.Header.Get("Upgrade") == "websocket" {
		var err error
		wsConn, _, err = wsUpgrade(r, w)
		if err != nil {
			return
		}
		defer untrackStream(wsConn)
	}

	if wsConn == nil {
		w.Header().Set("Content-Type", "application/json")
		render.Status(r, http.StatusOK)
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	t := statistic.DefaultManager
	buf := &bytes.Buffer{}
	var err error
	first := true
	for range tick.C {
		buf.Reset()

		inuse := t.Memory()
		// make chat.js begin with zero
		// this is shit var,but we need output 0 for first time
		if first {
			inuse = 0
			first = false
		}
		if err := json.NewEncoder(buf).Encode(Memory{
			Inuse:   inuse,
			OSLimit: metrics.MemoryLimit(), // read every tick, the limit can change at runtime
		}); err != nil {
			break
		}
		if wsConn == nil {
			_, err = w.Write(buf.Bytes())
			w.(http.Flusher).Flush()
		} else {
			err = wsWriteServerText(wsConn, buf.Bytes())
		}

		if err != nil {
			break
		}
	}
}

type Log struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
}
type LogStructuredField struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}
type LogStructured struct {
	Time    string               `json:"time"`
	Level   string               `json:"level"`
	Message string               `json:"message"`
	Fields  []LogStructuredField `json:"fields"`
}

func getLogs(w http.ResponseWriter, r *http.Request) {
	levelText := r.URL.Query().Get("level")
	if levelText == "" {
		levelText = "info"
	}

	formatText := r.URL.Query().Get("format")
	isStructured := false
	if formatText == "structured" {
		isStructured = true
	}

	level, ok := log.LogLevelMapping[levelText]
	if !ok {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	if isEmbeddedRequest(r) && level < log.Level() {
		level = log.Level()
	}

	var wsConn net.Conn
	if r.Header.Get("Upgrade") == "websocket" {
		var err error
		wsConn, _, err = wsUpgrade(r, w)
		if err != nil {
			return
		}
		defer untrackStream(wsConn)
	}

	if wsConn == nil {
		w.Header().Set("Content-Type", "application/json")
		render.Status(r, http.StatusOK)
	}

	ch := make(chan log.Event, 1024)
	sub := log.Subscribe()
	defer log.UnSubscribe(sub)
	buf := &bytes.Buffer{}

	go func() {
		for logM := range sub {
			select {
			case ch <- logM:
			default:
			}
		}
		close(ch)
	}()

	for {
		var logM log.Event
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			logM = ev
		}
		if logM.LogLevel < level {
			continue
		}
		buf.Reset()

		if !isStructured {
			if err := json.NewEncoder(buf).Encode(Log{
				Type:    logM.Type(),
				Payload: logM.Payload,
			}); err != nil {
				break
			}
		} else {
			newLevel := logM.Type()
			if newLevel == "warning" {
				newLevel = "warn"
			}
			if err := json.NewEncoder(buf).Encode(LogStructured{
				Time:    time.Now().Format(time.TimeOnly),
				Level:   newLevel,
				Message: logM.Payload,
				Fields:  []LogStructuredField{},
			}); err != nil {
				break
			}
		}

		var err error
		if wsConn == nil {
			_, err = w.Write(buf.Bytes())
			w.(http.Flusher).Flush()
		} else {
			err = wsWriteServerText(wsConn, buf.Bytes())
		}

		if err != nil {
			break
		}
	}
}

func version(w http.ResponseWriter, r *http.Request) {
	// "core" tells a client built for both cores which one it talks to;
	// clients of mihomo ignore the field.
	render.JSON(w, r, render.M{"meta": C.Meta, "version": C.Version, "core": C.MihomoName})
}
