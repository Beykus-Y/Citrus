package listener

import (
	"fmt"

	"github.com/metacubex/mihomo/common/structure"
	C "github.com/metacubex/mihomo/constant"
	IN "github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/listener/inbounduser"
)

func ParseListener(mapping map[string]any) (C.InboundListener, error) {
	decoder := structure.NewDecoder(structure.Option{TagName: "inbound", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	proxyType, existType := mapping["type"].(string)
	if !existType {
		return nil, fmt.Errorf("missing type")
	}

	var (
		listener C.InboundListener
		err      error
	)
	switch proxyType {
	case "socks":
		socksOption := &IN.SocksOption{UDP: defaultUDP(mapping)}
		err = decoder.Decode(mapping, socksOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewSocks(socksOption)
	case "http":
		httpOption := &IN.HTTPOption{}
		err = decoder.Decode(mapping, httpOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewHTTP(httpOption)
	case "tproxy":
		tproxyOption := &IN.TProxyOption{UDP: true}
		err = decoder.Decode(mapping, tproxyOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewTProxy(tproxyOption)
	case "redir":
		redirOption := &IN.RedirOption{}
		err = decoder.Decode(mapping, redirOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewRedir(redirOption)
	case "mixed":
		mixedOption := &IN.MixedOption{UDP: defaultUDP(mapping)}
		err = decoder.Decode(mapping, mixedOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewMixed(mixedOption)
	case "tunnel":
		tunnelOption := &IN.TunnelOption{}
		err = decoder.Decode(mapping, tunnelOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewTunnel(tunnelOption)
	case "tun":
		tunOption := &IN.TunOption{
			Stack:     C.TunMips,
			DNSHijack: []string{"0.0.0.0:53"}, // default hijack all dns query
		}
		err = decoder.Decode(mapping, tunOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewTun(tunOption)
	case "shadowsocks":
		shadowsocksOption := &IN.ShadowSocksOption{UDP: defaultUDP(mapping)}
		err = decoder.Decode(mapping, shadowsocksOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewShadowSocks(shadowsocksOption)
	case "snell":
		snellOption := &IN.SnellOption{UDP: true}
		err = decoder.Decode(mapping, snellOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewSnell(snellOption)
	case "vmess":
		return nil, C.ErrVMessRemoved
	case "vless":
		vlessOption := &IN.VlessOption{}
		err = decoder.Decode(mapping, vlessOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewVless(vlessOption)
	case "trojan":
		trojanOption := &IN.TrojanOption{}
		err = decoder.Decode(mapping, trojanOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewTrojan(trojanOption)
	case "hysteria2":
		hysteria2Option := &IN.Hysteria2Option{}
		err = decoder.Decode(mapping, hysteria2Option)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewHysteria2(hysteria2Option)
	case "hysteria2-realm":
		hysteria2RealmOption := IN.DefaultHysteria2RealmServerOption()
		err = decoder.Decode(mapping, hysteria2RealmOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewHysteria2RealmServer(hysteria2RealmOption)
	case "tuic":
		tuicOption := &IN.TuicOption{
			MaxIdleTime:           15000,
			AuthenticationTimeout: 1000,
			ALPN:                  []string{"h3"},
			MaxUdpRelayPacketSize: 1500,
			CongestionController:  "bbr",
		}
		err = decoder.Decode(mapping, tuicOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewTuic(tuicOption)
	case "shadowquic":
		shadowQuicOption := &IN.ShadowQuicOption{
			MaxIdleTime:          30000,
			ALPN:                 []string{"h3"},
			MaxDatagramFrameSize: 1400,
			CongestionController: "bbr",
			ZeroRTT:              true,
		}
		err = decoder.Decode(mapping, shadowQuicOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewShadowQuic(shadowQuicOption)
	case "anytls":
		anytlsOption := &IN.AnyTLSOption{}
		err = decoder.Decode(mapping, anytlsOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewAnyTLS(anytlsOption)
	case "mieru":
		mieruOption := &IN.MieruOption{}
		err = decoder.Decode(mapping, mieruOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewMieru(mieruOption)
	case "sudoku":
		sudokuOption := &IN.SudokuOption{}
		err = decoder.Decode(mapping, sudokuOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewSudoku(sudokuOption)
	case "trusttunnel":
		trusttunnelOption := &IN.TrustTunnelOption{}
		err = decoder.Decode(mapping, trusttunnelOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewTrustTunnel(trusttunnelOption)
	case "naive":
		naiveOption := &IN.NaiveOption{}
		err = decoder.Decode(mapping, naiveOption)
		if err != nil {
			return nil, err
		}
		listener, err = IN.NewNaive(naiveOption)
	default:
		return nil, fmt.Errorf("unsupport proxy type: %s", proxyType)
	}
	if err == nil {
		// the listeners whose users the users API manages: before Listen
		// these are the users of the configuration
		if lister, ok := listener.(interface{ Users() []C.InboundUser }); ok {
			inbounduser.WarnEmptySecrets(listener.Name(), lister.Users())
		}
	}
	return listener, err
}

// defaultUDP is the default of the udp option of the listeners that relay UDP
// next to TCP by default: on, except for a listener on a unix socket, which
// carries TCP streams only.
func defaultUDP(mapping map[string]any) bool {
	listen, _ := mapping["listen"].(string)
	return !IN.IsUnixListen(listen)
}
