package sdk

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/sdk/internal/packetflow"
	tun "github.com/metacubex/sing-tun"
)

// PacketFlow is a handle to one running raw-IP tunnel, suitable for Apple's
// public NEPacketTunnelFlow API. Stop closes it and unblocks ReadBatch.
// A stale handle is never attached to a subsequent start.
type PacketFlow struct {
	device *packetDevice
}

type packetDevice struct {
	*packetflow.Device
	settings string
}

type packetSettings struct {
	MTU            uint32         `json:"mtu"`
	IPv4           []netip.Prefix `json:"ipv4"`
	IPv6           []netip.Prefix `json:"ipv6"`
	DNS            []netip.Addr   `json:"dns"`
	IncludedRoutes []netip.Prefix `json:"includedRoutes"`
	ExcludedRoutes []netip.Prefix `json:"excludedRoutes"`
}

var _ tun.Tun = (*packetDevice)(nil)

// Close also supports rollback before configureTun has created the queues.
func (d *packetDevice) Close() error {
	if d.Device != nil {
		return d.Device.Close()
	}
	return nil
}

// A packet tunnel may change uplink without restarting. Keep IPv6 routes
// from the host configuration even when the core's startup probe is IPv4-only.
func preservePacketIPv6(platform string, enabled bool, requested []netip.Prefix, o *LC.Tun) error {
	if platform != "ios" || !enabled {
		return nil
	}
	if len(requested) == 0 {
		return errors.New("IPv6 enabled without an IPv6 tunnel prefix; refusing an unprotected tunnel")
	}
	o.Inet6Address = requested
	return nil
}

// configureTun runs exactly once under the SDK lifecycle lock before the
// listener starts. The host owns routes and addresses. Mipstack accepts raw IP
// buffers without utun headers or a platform-specific TUN file descriptor.
func (d *packetDevice) configureTun(o *LC.Tun) error {
	if d.Device != nil {
		return errors.New("packet flow device already configured")
	}
	if o.MTU == 0 {
		o.MTU = 1500
	}
	if o.MTU < 1280 || o.MTU > packetflow.MaxMTU {
		return fmt.Errorf("packet flow MTU must be between 1280 and %d", packetflow.MaxMTU)
	}
	if len(o.RouteAddressSet) > 0 || len(o.RouteExcludeAddressSet) > 0 {
		return errors.New("packet flow requires static OS routes; route-address-set is unsupported")
	}
	if len(o.IncludeInterface)+len(o.ExcludeInterface)+len(o.IncludeUID)+len(o.ExcludeUID)+len(o.IncludeUIDRange)+len(o.ExcludeUIDRange)+len(o.ExcludeSrcPort)+len(o.ExcludeSrcPortRange)+len(o.ExcludeDstPort)+len(o.ExcludeDstPortRange)+len(o.IncludeAndroidUser)+len(o.IncludePackage)+len(o.ExcludePackage)+len(o.IncludeMACAddress)+len(o.ExcludeMACAddress) > 0 {
		return errors.New("packet flow does not support platform-specific OS route filters")
	}
	o.AutoRoute = false
	o.AutoDetectInterface = false
	o.AutoRedirect = false
	o.FileDescriptor = 0
	o.Stack = C.TunMips
	o.GSO = false
	o.RecvMsgX = false
	o.SendMsgX = false
	o.DNSMode = "disabled" // The host installs DNS; existing handler still hijacks packets.
	settings := packetSettings{
		MTU:            o.MTU,
		IPv4:           append([]netip.Prefix{}, o.Inet4Address...),
		IPv6:           append([]netip.Prefix{}, o.Inet6Address...),
		IncludedRoutes: append([]netip.Prefix{}, o.RouteAddress...),
		ExcludedRoutes: append([]netip.Prefix{}, o.RouteExcludeAddress...),
		DNS:            make([]netip.Addr, 0),
	}
	if len(settings.IPv4)+len(settings.IPv6) == 0 {
		return errors.New("packet flow requires at least one tunnel IP address")
	}
	settings.IncludedRoutes = append(settings.IncludedRoutes, o.Inet4RouteAddress...)
	settings.IncludedRoutes = append(settings.IncludedRoutes, o.Inet6RouteAddress...)
	settings.ExcludedRoutes = append(settings.ExcludedRoutes, o.Inet4RouteExcludeAddress...)
	settings.ExcludedRoutes = append(settings.ExcludedRoutes, o.Inet6RouteExcludeAddress...)
	// Host route destination addresses must be canonical network prefixes.
	// An unavailable family has no corresponding NE IP settings and must not
	// appear as a route that the host is expected to install.
	normalize := func(routes []netip.Prefix) ([]netip.Prefix, error) {
		out := make([]netip.Prefix, 0, len(routes))
		for _, route := range routes {
			if !route.IsValid() {
				return nil, errors.New("invalid packet flow route")
			}
			if route.Addr().Is4() && len(settings.IPv4) == 0 ||
				route.Addr().Is6() && len(settings.IPv6) == 0 {
				continue
			}
			out = append(out, route.Masked())
		}
		return out, nil
	}
	explicitRoutes := len(settings.IncludedRoutes) > 0
	var err error
	settings.IncludedRoutes, err = normalize(settings.IncludedRoutes)
	if err != nil {
		return err
	}
	settings.ExcludedRoutes, err = normalize(settings.ExcludedRoutes)
	if err != nil {
		return err
	}
	if !explicitRoutes {
		if len(settings.IPv4) > 0 {
			settings.IncludedRoutes = append(settings.IncludedRoutes, netip.MustParsePrefix("0.0.0.0/0"))
		}
		if len(settings.IPv6) > 0 {
			settings.IncludedRoutes = append(settings.IncludedRoutes, netip.MustParsePrefix("::/0"))
		}
	}
	for _, prefix := range settings.IPv4 {
		if !prefix.Addr().Is4() {
			return fmt.Errorf("invalid IPv4 tunnel prefix %s", prefix)
		}
	}
	for _, prefix := range settings.IPv6 {
		if !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
			return fmt.Errorf("invalid IPv6 tunnel prefix %s", prefix)
		}
	}
	for _, prefix := range append(append([]netip.Prefix{}, settings.IPv4...), settings.IPv6...) {
		if !prefix.IsValid() || !prefix.Contains(prefix.Addr().Next()) {
			return fmt.Errorf("no DNS address in tunnel prefix %s", prefix)
		}
		dns := prefix.Addr().Next()
		if prefix.Addr().Is4() && prefix.Bits() < 31 {
			network := prefix.Masked().Addr().As4()
			broadcast := network
			for i := prefix.Bits(); i < 32; i++ {
				broadcast[i/8] |= byte(1 << (7 - i%8))
			}
			if prefix.Addr().As4() == network || dns.As4() == broadcast {
				return fmt.Errorf("IPv4 tunnel prefix has no usable host and DNS addresses: %s", prefix)
			}
		}
		for _, exclude := range settings.ExcludedRoutes {
			if exclude.Contains(dns) {
				return fmt.Errorf("tunnel DNS address %s is excluded by OS route", dns)
			}
		}
		settings.DNS = append(settings.DNS, dns)
		settings.IncludedRoutes = append(settings.IncludedRoutes, netip.PrefixFrom(dns, dns.BitLen()))
	}
	data, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	d.Device = packetflow.New(int(o.MTU))
	d.settings = string(data)
	return nil
}

// StartPacketFlow starts the singleton core with externally managed raw IP
// packet I/O. It does not create an OS VPN or install network settings.
func StartPacketFlow(yaml string) (*PacketFlow, error) {
	device := &packetDevice{}
	if err := startWithDevice(yaml, device, sing_tun.NewWithDevice); err != nil {
		return nil, err
	}
	return &PacketFlow{device: device}, nil
}

// Settings returns the exact, immutable JSON network settings for the host.
func (p *PacketFlow) Settings() string {
	if p == nil || p.device == nil {
		return ""
	}
	return p.device.settings
}

// PushBatch supplies up to 64 raw IP packets. Wire format: repeated unsigned
// 16-bit big-endian byte count followed by that many raw IP bytes.
// It returns the accepted count. It never waits for space in the input queue.
func (p *PacketFlow) PushBatch(frames []byte) int32 {
	if p == nil || p.device == nil {
		return 0
	}
	return p.device.PushBatch(frames)
}

// ReadBatch waits for one or more raw IP packets to send to the OS.
// maxPackets must be between 1 and 64. Use a worker queue, not the UI thread.
func (p *PacketFlow) ReadBatch(maxPackets int32) ([]byte, error) {
	if p == nil || p.device == nil {
		return nil, errors.New("uninitialized packet flow handle")
	}
	return p.device.ReadBatch(maxPackets)
}

func (p *PacketFlow) IngressDropped() int64 {
	if p == nil || p.device == nil {
		return 0
	}
	return p.device.IngressDropped()
}
func (p *PacketFlow) EgressDropped() int64 {
	if p == nil || p.device == nil {
		return 0
	}
	return p.device.EgressDropped()
}
