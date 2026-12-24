package dns

// export functions from tunnel module

import "github.com/metacubex/mihomo/tunnel"

const RespectRules = tunnel.DnsRespectRules

type dnsDialer = tunnel.DNSDialer

var newDNSDialer = tunnel.NewDNSDialer

var captureDNSContext = tunnel.CaptureDNSContext
var bindDNSContext = tunnel.BindDNSContext
var embeddedDNSContext = tunnel.EmbeddedDNSContext
