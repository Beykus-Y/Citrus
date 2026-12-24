package inbound_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/structure"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingDialer counts the bytes the client puts on the wire.
type countingDialer struct {
	abortiveDialer
	sent *atomic.Int64
}

type countingConn struct {
	net.Conn
	sent *atomic.Int64
}

func (d countingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := d.abortiveDialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: c, sent: d.sent}, nil
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.sent.Add(int64(n))
	return n, err
}

// TestSudokuPaddingInterop runs a client and a server of every pairing of
// padding settings, as configurations write them, against each other: the
// padding of one side is its own matter. The bytes of the client on the
// wire show the padding it uses: an explicit padding-rate: 0 is no padding,
// with the legacy pair next to it too.
func TestSudokuPaddingInterop(t *testing.T) {
	setupRuntimeTunnel()
	echo := startEchoServer(t)
	paddings := []struct {
		name string
		keys map[string]any
	}{
		{"unset", nil},
		{"0", map[string]any{"padding-rate": 0}},
		{"0 over the pair", map[string]any{"padding-rate": 0, "padding-min": 40, "padding-max": 50}},
		{"pair", map[string]any{"padding-min": 40, "padding-max": 50}},
		{"0.5", map[string]any{"padding-rate": 0.5}},
	}
	const payload = 256 << 10
	for _, version := range []string{"v1", "v2"} {
		t.Run(version, func(t *testing.T) {
			sent := make(map[string]int64) // on the wire, by client padding
			for _, server := range paddings {
				for _, client := range paddings {
					m := map[string]any{"name": "sudoku-padding", "listen": "127.0.0.1", "port": 0, "key": "padding-key"}
					if version == "v2" {
						m["key"] = sudokuV2ServerKey
						m["users"] = []any{map[string]any{"key": sudokuV2Credential, "alias": "test"}}
						m["udp-mode"] = "off"
					}
					for k, v := range server.keys {
						m[k] = v
					}
					var inOption inbound.SudokuOption
					dec := structure.NewDecoder(structure.Option{TagName: "inbound", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
					require.NoError(t, dec.Decode(m, &inOption))
					in, err := inbound.NewSudoku(&inOption)
					require.NoError(t, err)
					require.NoError(t, in.Listen(tunnel.Tunnel))
					addr := netip.MustParseAddrPort(in.Address())

					m = map[string]any{"name": "sudoku-padding", "server": addr.Addr().String(), "port": int(addr.Port()), "key": "padding-key"}
					if version == "v2" {
						m["key"], m["server-key"] = sudokuV2UserKey, sudokuV2ServerPub
					}
					for k, v := range client.keys {
						m[k] = v
					}
					var wire atomic.Int64
					var outOption outbound.SudokuOption
					dec = structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
					require.NoError(t, dec.Decode(m, &outOption))
					outOption.DialerForAPI = countingDialer{sent: &wire}
					out, err := outbound.NewSudoku(outOption)
					require.NoError(t, err)

					assert.NoError(t, echoBytes(out, echo, payload), "client %s, server %s", client.name, server.name)
					sent[client.name] = wire.Load()
					_ = out.Close()
					_ = in.Close()
				}
			}
			none := float64(sent["unset"])
			assert.InEpsilon(t, none, sent["0"], 0.02, "padding-rate: 0")
			assert.InEpsilon(t, none, sent["0 over the pair"], 0.02, "padding-rate: 0 with the legacy pair")
			if version == "v2" { // the rate itself; version 1 draws from [0, rate]
				assert.InEpsilon(t, 1.5*none, sent["pair"], 0.02, "padding-max: 50")
				assert.InEpsilon(t, 1.5*none, sent["0.5"], 0.02, "padding-rate: 0.5")
			}
		})
	}
}

// echoBytes sends n bytes through out to the echo server and reads them back.
func echoBytes(out C.ProxyAdapter, echo netip.AddrPort, n int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := out.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: echo.Addr(), DstPort: echo.Port()})
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	go func() { _, _ = conn.Write(make([]byte, n)) }()
	_, err = io.CopyN(io.Discard, conn, n)
	return err
}
