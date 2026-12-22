package outbound

import (
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// What the applications' datagrams through a desync outbound with udp did
// lately, per peer, for GET /proxies: a client that picks a UDP strategy for
// a voice call reads whether datagrams still arrive from each server, which
// a probe of its own cannot tell. Only counters and times are kept: no
// payload, no SSRC, no local address. The controller's probes (metadata type
// INNER) are not counted.
const (
	desyncActivityPeers  = 32              // peers kept; the quietest one gives way to a new one
	desyncActivityWindow = 2 * time.Minute // a peer quiet for longer is forgotten
)

// desyncUDPObservation is one peer. TX is what the application sent, RX
// what it received; the times are Unix milliseconds.
type desyncUDPObservation struct {
	Endpoint  string `json:"endpoint"`
	FirstMS   int64  `json:"firstMS"`
	LastTXMS  int64  `json:"lastTXMS"`
	LastRXMS  int64  `json:"lastRXMS"`
	TXPackets uint64 `json:"txPackets"`
	RXPackets uint64 `json:"rxPackets"`
	TXBytes   uint64 `json:"txBytes"`
	RXBytes   uint64 `json:"rxBytes"`
	// Datagrams of the RTP IP discovery (a 74-byte request or response, as
	// Discord's voice servers use it) and datagrams shaped like RTP media
	// (version 2, a dynamic payload type). A hint of what flows, not proof
	// that a call is heard.
	DiscoveryTX uint64 `json:"discoveryTX"`
	DiscoveryRX uint64 `json:"discoveryRX"`
	MediaTX     uint64 `json:"mediaTX"`
	MediaRX     uint64 `json:"mediaRX"`
}

func (o desyncUDPObservation) last() int64 { return max(o.LastTXMS, o.LastRXMS) }

type desyncUDPActivity struct {
	mu    sync.Mutex
	peers map[string]*desyncUDPObservation
}

// desyncDiscovery returns the SSRC of an RTP IP discovery datagram of the
// given kind: 1 a request, 2 a response.
func desyncDiscovery(data []byte, kind uint16) (uint32, bool) {
	if len(data) != 74 || binary.BigEndian.Uint16(data[:2]) != kind || binary.BigEndian.Uint16(data[2:4]) != 70 {
		return 0, false
	}
	return binary.BigEndian.Uint32(data[4:8]), true
}

func (a *desyncUDPActivity) observe(data []byte, addr net.Addr, received bool) {
	if a == nil || addr == nil {
		return
	}
	now := time.Now().UnixMilli()
	endpoint := addr.String()
	_, request := desyncDiscovery(data, 1)
	_, response := desyncDiscovery(data, 2)
	discovery := request || response
	media := len(data) >= 12 && data[0]>>6 == 2 && data[1]&0x7f >= 96

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.peers == nil {
		a.peers = make(map[string]*desyncUDPObservation)
	}
	o := a.peers[endpoint]
	if o == nil {
		if len(a.peers) >= desyncActivityPeers {
			quietest, at := "", int64(1<<63-1)
			for key, p := range a.peers {
				if p.last() < at {
					quietest, at = key, p.last()
				}
			}
			delete(a.peers, quietest)
		}
		o = &desyncUDPObservation{Endpoint: endpoint, FirstMS: now}
		a.peers[endpoint] = o
	}
	if received {
		o.LastRXMS = now
		o.RXPackets++
		o.RXBytes += uint64(len(data))
		if discovery {
			o.DiscoveryRX++
		}
		if media {
			o.MediaRX++
		}
	} else {
		o.LastTXMS = now
		o.TXPackets++
		o.TXBytes += uint64(len(data))
		if discovery {
			o.DiscoveryTX++
		}
		if media {
			o.MediaTX++
		}
	}
}

// snapshot returns the peers heard from or sent to within the window, by
// endpoint, and forgets the others.
func (a *desyncUDPActivity) snapshot() []desyncUDPObservation {
	out := []desyncUDPObservation{}
	if a == nil {
		return out
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	cutoff := time.Now().Add(-desyncActivityWindow).UnixMilli()
	for key, p := range a.peers {
		if p.last() < cutoff {
			delete(a.peers, key)
			continue
		}
		out = append(out, *p)
	}
	slices.SortFunc(out, func(x, y desyncUDPObservation) int { return strings.Compare(x.Endpoint, y.Endpoint) })
	return out
}

// desyncObservedPacketConn counts the datagrams of one application session.
// It hides the conn below from upstream casts as desyncPacketConn does.
type desyncObservedPacketConn struct {
	net.PacketConn
	activity *desyncUDPActivity
}

func (c *desyncObservedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if err == nil {
		c.activity.observe(p[:n], addr, false)
	}
	return n, err
}

func (c *desyncObservedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.activity.observe(p[:n], addr, true)
	}
	return n, addr, err
}
