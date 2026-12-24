package route

// POST /proxies/{name}/desync/profile-probe: test the route behind a group.
//
// {name} is a group that holds a desync outbound: a selector placed in front
// of the rules of a subscription, say. When no strategy gets a service
// through, a client can put the selector on PASS and let the subscription
// carry the service, but only if the subscription would send it through a
// server and that server works: a subscription that sends the service DIRECT
// or rejects it is no reserve. This endpoint answers that before anything is
// switched. It finds where a connection would go with the group on PASS
// (tunnel.ResolveProfile: the full rule order, the selection untouched) and
// tests that route:
//
//	{"urls": ["https://www.youtube.com/generate_204"], "process": "chrome.exe"}
//	    a HEAD to each URL (https, 1 to 4) through the route, 2xx passes;
//	    process, optional, is what PROCESS-NAME (a path: PROCESS-PATH) rules
//	    see
//	{"target": "203.0.113.7:50003"}
//	    the peer of an active UDP connection that goes through the group
//	    (or would by the rules): the discovery probe of desync/udp-probe
//	    through the route; 12 sent, 10 answered, at most one missing in a row
//
// The answer is {"ok", "route", "code", "durationMS"}, with sent, received
// and maxConsecutiveLoss for UDP. route is remote (through a server),
// direct, blocked, no_udp or unavailable; only remote is tested. The name of
// the route's proxy is not returned. Two probes run at a time, 16 s at most.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

const (
	desyncProfileTimeout = 16 * time.Second
	desyncProfileHTTPS   = 6 * time.Second
	desyncProfileURLs    = 4
	desyncProfileURLLen  = 2048
	// desyncProfileReceived and desyncProfileMinMS: a UDP route passes with
	// this many answers to the 12 requests, after at least this long.
	desyncProfileReceived = 10
	desyncProfileMinMS    = 1500
)

var desyncProfileProbeSlots = make(chan struct{}, 2)

type desyncProfileProbeResult struct {
	OK                    bool   `json:"ok"`
	Route                 string `json:"route"`
	Code                  string `json:"code,omitempty"`
	DurationMS            int64  `json:"durationMS"`
	*desyncUDPProbeResult `json:",omitempty"`
}

// desyncGroup tells whether p is a group with a desync outbound.
func desyncGroup(p C.Proxy) bool {
	g, ok := p.Adapter().(outboundgroup.ProxyGroup)
	if !ok {
		return false
	}
	for _, member := range g.Proxies() {
		if member.Type() == C.Desync {
			return true
		}
	}
	return false
}

// desyncProfileKind tells what kind of route p is for m: remote when it ends
// at a proxy server, direct for DIRECT and desync outbounds, blocked for a
// rejection, no_udp when a group or the proxy on the way carries no UDP.
func desyncProfileKind(p C.Proxy, m *C.Metadata) string {
	seen := map[string]bool{}
	for depth := 0; p != nil && depth < 16; depth++ {
		if seen[p.Name()] {
			return "unavailable"
		}
		seen[p.Name()] = true
		if m.NetWork == C.UDP && !p.SupportUDP() {
			return "no_udp"
		}
		switch p.Type() {
		case C.Direct, C.Compatible, C.Desync:
			return "direct"
		case C.Reject, C.RejectDrop, C.Pass, C.PassRule, C.Rematch, C.Dns:
			return "blocked"
		}
		next := p.Unwrap(m, false)
		if next == nil {
			return "remote"
		}
		p = next
	}
	return "unavailable"
}

type desyncProfileRequest struct {
	URLs    []string `json:"urls,omitempty"`
	Process string   `json:"process,omitempty"`
	Target  string   `json:"target,omitempty"`
}

// parse checks the request: either URLs (with an optional process) or a
// target.
func (req desyncProfileRequest) parse() ([]*url.URL, netip.AddrPort, error) {
	if req.Target != "" {
		if len(req.URLs) != 0 || req.Process != "" {
			return nil, netip.AddrPort{}, errors.New("target goes alone")
		}
		target, err := netip.ParseAddrPort(req.Target)
		return nil, target, err
	}
	if len(req.URLs) == 0 || len(req.URLs) > desyncProfileURLs {
		return nil, netip.AddrPort{}, fmt.Errorf("1 to %d urls", desyncProfileURLs)
	}
	if len(req.Process) > 255 || strings.ContainsFunc(req.Process, unicode.IsControl) {
		return nil, netip.AddrPort{}, errors.New("process is a name or a path")
	}
	urls := make([]*url.URL, 0, len(req.URLs))
	for _, raw := range req.URLs {
		u, err := url.Parse(raw)
		if err != nil || len(raw) > desyncProfileURLLen || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return nil, netip.AddrPort{}, fmt.Errorf("%q is no https URL", raw)
		}
		urls = append(urls, u)
	}
	return urls, netip.AddrPort{}, nil
}

func probeDesyncProfile(w http.ResponseWriter, r *http.Request) {
	proxy := r.Context().Value(CtxKeyProxy).(C.Proxy)
	var req desyncProfileRequest
	err := decodeDesyncProbe(r, 16<<10, &req)
	var (
		urls   []*url.URL
		target netip.AddrPort
	)
	if err == nil {
		urls, target, err = req.parse()
	}
	if err == nil && !desyncGroup(proxy) {
		err = errors.New("not a group that holds a desync outbound")
	}
	if err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(fmt.Sprintf(`expected a group with a desync outbound and {"urls": [...], "process": "..."} or {"target": "address:port"}: %v`, err)))
		return
	}
	select {
	case desyncProfileProbeSlots <- struct{}{}:
		defer func() { <-desyncProfileProbeSlots }()
	default:
		render.Status(r, http.StatusTooManyRequests)
		render.JSON(w, r, newError("two profile probes are already running"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), desyncProfileTimeout)
	defer cancel()
	start := time.Now()
	out := desyncProfileProbeResult{Route: "unavailable"}
	if urls != nil {
		probeDesyncProfileHTTPS(ctx, proxy.Name(), urls, req.Process, &out)
	} else {
		probeDesyncProfileUDP(ctx, proxy, target, &out)
	}
	out.DurationMS = time.Since(start).Milliseconds()
	render.JSON(w, r, out)
}

func probeDesyncProfileHTTPS(ctx context.Context, group string, urls []*url.URL, process string, out *desyncProfileProbeResult) {
	for _, u := range urls {
		port := u.Port()
		if port == "" {
			port = "443"
		}
		m := &C.Metadata{}
		if err := m.SetRemoteAddress(net.JoinHostPort(u.Hostname(), port)); err != nil {
			out.Code = "profile_unavailable"
			return
		}
		m.NetWork, m.Type = C.TCP, C.INNER
		if strings.ContainsAny(process, `/\`) {
			m.ProcessPath = process
			m.Process = filepath.Base(strings.ReplaceAll(process, `\`, "/"))
		} else {
			m.Process = process
		}
		// m becomes the metadata the route was chosen for: dial that
		p, err := tunnel.ResolveProfile(ctx, m, group)
		if err != nil {
			out.Code = "profile_unavailable"
			return
		}
		out.Route = desyncProfileKind(p, m)
		if out.Route != "remote" {
			out.Code = "reserve_" + out.Route
			return
		}
		one, cancel := context.WithTimeout(ctx, desyncProfileHTTPS)
		err = desyncProfileHead(one, p, m.Pure(), u)
		cancel()
		if err != nil {
			out.Code = "reserve_https"
			return
		}
	}
	out.OK = true
}

func probeDesyncProfileUDP(ctx context.Context, group C.Proxy, target netip.AddrPort, out *desyncProfileProbeResult) {
	m, _ := desyncObservedPeer(ctx, target, []C.Proxy{group})
	if m == nil {
		out.Code = "endpoint_changed"
		return
	}
	// m is a copy and becomes the metadata the route was chosen for: dial that
	p, err := tunnel.ResolveProfile(ctx, m, group.Name())
	if err != nil {
		out.Code = "profile_unavailable"
		return
	}
	if m.DstIP.Unmap() != target.Addr().Unmap() { // hosts changed since
		out.Code = "endpoint_changed"
		return
	}
	out.Route = desyncProfileKind(p, m)
	if out.Route != "remote" {
		out.Code = "reserve_" + out.Route
		return
	}
	if !desyncUDPProbeBusy.CompareAndSwap(false, true) {
		out.Code = "busy"
		return
	}
	defer desyncUDPProbeBusy.Store(false)
	m.Type = C.INNER // the probe is no application's traffic
	pc, err := p.ListenPacketContext(ctx, m.Pure())
	if err != nil {
		out.Code = "reserve_socket"
		return
	}
	defer pc.Close()
	result, err := runDesyncUDPProbe(ctx, pc, target)
	out.desyncUDPProbeResult = &result
	out.OK = err == nil && result.Sent == desyncUDPProbeRequests && result.Received >= desyncProfileReceived &&
		result.MaxConsecutiveLoss <= 1 && result.DurationMS >= desyncProfileMinMS
	if !out.OK {
		out.Code = "reserve_udp_loss"
	}
}

// desyncProfileHead sends HEAD to u through p. The certificate is checked
// against the system roots, redirects are not followed, 2xx passes.
func desyncProfileHead(ctx context.Context, p C.Proxy, m *C.Metadata, u *url.URL) error {
	tlsConfig, err := ca.GetTLSConfig(ca.Option{})
	if err != nil {
		return err
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return p.DialContext(ctx, m.Clone())
		},
		TLSClientConfig:     tlsConfig,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("HTTP " + strconv.Itoa(resp.StatusCode))
	}
	return nil
}
