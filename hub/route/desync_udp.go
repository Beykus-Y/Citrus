package route

// POST /proxies/{name}/desync/udp-probe: try a UDP strategy on a live peer.
//
// A client that picks the UDP strategy of a voice route tries its desync
// outbounds on the server an application is talking to right now. The
// caller names the outbound and the peer, nothing else: the outbound must be
// a desync outbound with udp, held by a group, and the peer must be the
// destination of an active UDP connection that goes through that group (or
// would by the rules, when the group is a selector on PASS for now). No
// address, payload or packet count comes from the request.
//
// The probe sends the RTP IP discovery request, the first exchange of a
// Discord voice connection (74 bytes: type 1, length 70, a random SSRC),
// twelve times 180 ms apart, and counts the answers from the peer (type 2,
// length 70, the same SSRC). Nothing of a real call is captured or replayed.
// It stops after three answers in a row are missing. One probe runs at a
// time, 18 s at most.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

const (
	desyncUDPProbeRequests = 12
	desyncUDPProbeGap      = 180 * time.Millisecond
	desyncUDPProbeWait     = 800 * time.Millisecond
	desyncUDPProbeTimeout  = 18 * time.Second
	// desyncUDPProbeFlows bounds the connections to one peer that are
	// matched against the rules for one request.
	desyncUDPProbeFlows = 16
)

// desyncUDPProbeBusy is held by the probe of either endpoint.
var desyncUDPProbeBusy atomic.Bool

// desyncCGNAT is the shared address space (RFC 6598), not a public peer.
var desyncCGNAT = netip.MustParsePrefix("100.64.0.0/10")

type desyncUDPProbeResult struct {
	Sent               int   `json:"sent"`
	Received           int   `json:"received"`
	MaxConsecutiveLoss int   `json:"maxConsecutiveLoss"`
	DurationMS         int64 `json:"durationMS"`
}

// decodeDesyncProbe reads a request body of one JSON object with only the
// fields of v.
func decodeDesyncProbe(r *http.Request, limit int64, v any) error {
	d := json.NewDecoder(io.LimitReader(r.Body, limit))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("one JSON object expected")
	}
	return nil
}

// desyncPublicPeer tells whether target is a public address on a port of
// 1024 or more: what a voice server listens on, never a local service.
func desyncPublicPeer(target netip.AddrPort) bool {
	a := target.Addr().Unmap()
	return target.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !desyncCGNAT.Contains(a) && target.Port() >= 1024
}

// desyncGroupsOf returns the groups that hold p.
func desyncGroupsOf(proxies map[string]C.Proxy, p C.Proxy) []C.Proxy {
	var out []C.Proxy
	for _, group := range proxies {
		g, ok := group.Adapter().(outboundgroup.ProxyGroup)
		if !ok {
			continue
		}
		if slices.Contains(g.Proxies(), p) {
			out = append(out, group)
		}
	}
	return out
}

// desyncObservedPeer returns a copy of the metadata of an active UDP
// connection of an application to target, with the name of the group in
// groups that it goes through, or would go through by the rules.
func desyncObservedPeer(ctx context.Context, target netip.AddrPort, groups []C.Proxy) (*C.Metadata, string) {
	if !desyncPublicPeer(target) || len(groups) == 0 {
		return nil, ""
	}
	addr := target.Addr().Unmap()
	var (
		found   *C.Metadata
		group   string
		pending []*C.Metadata
	)
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		info := c.Info()
		m := info.Metadata
		if m == nil || m.NetWork != C.UDP || m.Type == C.INNER || m.DstIP.Unmap() != addr || m.DstPort != target.Port() {
			return true
		}
		for _, g := range groups {
			if slices.Contains(info.Chain, g.Name()) {
				found, group = m.Clone(), g.Name()
				return false
			}
		}
		if len(pending) < desyncUDPProbeFlows {
			pending = append(pending, m.Clone())
		}
		return true
	})
	if found != nil {
		return found, group
	}
	// A connection that went elsewhere because the group is on PASS (or was
	// opened before the group was in the rules) still belongs to the group.
	for _, m := range pending {
		for _, g := range groups {
			if tunnel.RoutesThrough(ctx, m.Clone(), g.Name()) {
				return m, g.Name()
			}
		}
	}
	return nil, ""
}

func probeDesyncUDP(w http.ResponseWriter, r *http.Request) {
	proxy := r.Context().Value(CtxKeyProxy).(C.Proxy)
	var req struct {
		Target string `json:"target"`
	}
	err := decodeDesyncProbe(r, 1024, &req)
	var target netip.AddrPort
	if err == nil {
		target, err = netip.ParseAddrPort(req.Target)
	}
	d := outbound.DesyncOf(proxy.Adapter())
	if err != nil || d == nil || !d.UDPEnabled() {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(`expected a desync outbound with udp and {"target": "address:port"}`))
		return
	}
	if m, _ := desyncObservedPeer(r.Context(), target, desyncGroupsOf(tunnel.Proxies(), proxy)); m == nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("the target is no peer of an active UDP connection through a group that holds this outbound"))
		return
	}
	if !desyncUDPProbeBusy.CompareAndSwap(false, true) {
		render.Status(r, http.StatusTooManyRequests)
		render.JSON(w, r, newError("a UDP probe is already running"))
		return
	}
	defer desyncUDPProbeBusy.Store(false)
	ctx, cancel := context.WithTimeout(r.Context(), desyncUDPProbeTimeout)
	defer cancel()
	// INNER: the probe is no application's traffic, the outbound's activity
	// telemetry does not count it.
	pc, err := proxy.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, Type: C.INNER, DstIP: target.Addr().Unmap(), DstPort: target.Port()})
	if err != nil {
		render.Status(r, http.StatusServiceUnavailable)
		render.JSON(w, r, newError(fmt.Sprintf("UDP socket of the outbound: %v", err)))
		return
	}
	defer pc.Close()
	result, err := runDesyncUDPProbe(ctx, pc, target)
	if err != nil {
		render.Status(r, http.StatusServiceUnavailable)
		render.JSON(w, r, newError(fmt.Sprintf("UDP probe: %v", err)))
		return
	}
	render.JSON(w, r, result)
}

// desyncAddrPortOf is the address and port of a peer as a packet conn reports
// it.
func desyncAddrPortOf(a net.Addr) netip.AddrPort {
	switch v := a.(type) {
	case *net.UDPAddr:
		return v.AddrPort()
	case interface{ AddrPort() netip.AddrPort }:
		return v.AddrPort()
	case nil:
		return netip.AddrPort{}
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}

// runDesyncUDPProbe sends the discovery requests to target through pc and
// counts the answers.
func runDesyncUDPProbe(ctx context.Context, pc net.PacketConn, target netip.AddrPort) (out desyncUDPProbeResult, err error) {
	start := time.Now()
	defer func() { out.DurationMS = time.Since(start).Milliseconds() }()
	stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stop()
	buffer := make([]byte, 2048)
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	addr := net.UDPAddrFromAddrPort(target)
	consecutive := 0
	for i := 0; i < desyncUDPProbeRequests; i++ {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		request := make([]byte, 74)
		binary.BigEndian.PutUint16(request, 1)
		binary.BigEndian.PutUint16(request[2:], 70)
		if _, err = rand.Read(request[4:8]); err != nil {
			return out, err
		}
		deadline := time.Now().Add(desyncUDPProbeWait)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		if err = pc.SetDeadline(deadline); err != nil {
			return out, err
		}
		out.Sent++
		if _, err = pc.WriteTo(request, addr); err != nil {
			return out, fmt.Errorf("UDP write: %w", err)
		}
		received := false
		for {
			n, from, readErr := pc.ReadFrom(buffer)
			if readErr != nil {
				if ctx.Err() != nil {
					return out, ctx.Err()
				}
				var ne net.Error
				if errors.As(readErr, &ne) && ne.Timeout() {
					break
				}
				return out, readErr
			}
			peer := desyncAddrPortOf(from)
			if peer.Addr().Unmap() == target.Addr() && peer.Port() == target.Port() &&
				n == 74 && binary.BigEndian.Uint16(buffer[:2]) == 2 && binary.BigEndian.Uint16(buffer[2:4]) == 70 &&
				bytes.Equal(buffer[4:8], request[4:8]) {
				received = true
				out.Received++
				break
			}
		}
		if received {
			consecutive = 0
		} else {
			consecutive++
			out.MaxConsecutiveLoss = max(out.MaxConsecutiveLoss, consecutive)
		}
		if consecutive >= 3 {
			break
		}
		timer := time.NewTimer(desyncUDPProbeGap)
		select {
		case <-ctx.Done():
			timer.Stop()
			return out, ctx.Err()
		case <-timer.C:
		}
	}
	return out, nil
}
