package inbound

import (
	"fmt"
	"testing"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The padding of every combination of padding-rate and the legacy pair, as
// a configuration writes them, on both protocol versions. An explicit
// padding-rate: 0 turns padding off; only a missing (or null) one leaves the
// choice to padding-min and padding-max. adapter/outbound has the same table.
func TestSudokuPaddingRateResolved(t *testing.T) {
	serverKey, _ := session.GenerateKey()
	userKey, _ := session.GenerateKey()
	credential, err := session.Credential(userKey)
	require.NoError(t, err)

	pairs := []struct {
		name string
		keys map[string]any
		rate float64 // without padding-rate
	}{
		{"no pair", nil, 0},
		{"pair", map[string]any{"padding-min": 2, "padding-max": 7}, 0.07},
		{"max", map[string]any{"padding-max": 5}, 0.05},
		{"min", map[string]any{"padding-min": 5}, 0.30},
		{"zero pair", map[string]any{"padding-min": 0, "padding-max": 0}, 0},
	}
	rates := []struct {
		name  string
		value any
		set   bool // the key is in the map
		wins  bool // over the pair
		want  float64
	}{
		{name: "absent"},
		{name: "null", set: true},
		{name: "0", value: 0, set: true, wins: true},
		{name: "0.0", value: 0.0, set: true, wins: true},
		{name: `"0"`, value: "0", set: true, wins: true},
		{name: "0.25", value: 0.25, set: true, wins: true, want: 0.25},
		{name: "1", value: 1, set: true, wins: true, want: 1},
	}
	for _, version := range []int{1, 2} {
		for _, pair := range pairs {
			for _, rate := range rates {
				t.Run(fmt.Sprintf("v%d/%s/rate %s", version, pair.name, rate.name), func(t *testing.T) {
					m := map[string]any{"name": "sudoku-in", "listen": "127.0.0.1", "port": 0, "key": serverKey}
					if version == 2 {
						m["users"] = []any{map[string]any{"key": credential, "alias": "alice"}}
					}
					for k, v := range pair.keys {
						m[k] = v
					}
					if rate.set {
						m["padding-rate"] = rate.value
					}
					want := pair.rate
					if rate.wins {
						want = rate.want
					}

					var option SudokuOption
					dec := structure.NewDecoder(structure.Option{TagName: "inbound", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
					require.NoError(t, dec.Decode(m, &option))
					in, err := NewSudoku(&option)
					require.NoError(t, err)
					assert.Equal(t, want, in.serverConf.PaddingRate)
				})
			}
		}
	}
}
