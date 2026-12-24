package sdk

import (
	"errors"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/dns"
)

func checkAndroidDNS(d *config.DNS) error {
	groups := [][]dns.NameServer{d.DefaultNameserver, d.NameServer, d.Fallback, d.ProxyServerNameserver, d.DirectNameServer}
	for _, policy := range [][]dns.Policy{d.NameServerPolicy, d.ProxyServerPolicy} {
		for _, entry := range policy {
			groups = append(groups, entry.NameServers)
		}
	}
	for _, group := range groups {
		for _, ns := range group {
			if ns.Net == "system" {
				return errors.New("system DNS is unavailable in the Android AAR; pass explicit DNS servers from LinkProperties")
			}
		}
	}
	return nil
}
