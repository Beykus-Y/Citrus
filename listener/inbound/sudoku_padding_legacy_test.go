package inbound_test

import (
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Configs written before padding-rate, the Mikan panel's among them, set
// padding-min and padding-max. Citrus still reads them, on both sides; the
// mapping itself is tested in transport/sudoku.

func TestSudokuLegacyPaddingDecoded(t *testing.T) {
	var in inbound.SudokuOption
	dec := structure.NewDecoder(structure.Option{TagName: "inbound", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	require.NoError(t, dec.Decode(map[string]any{
		"name": "sudoku-in", "port": 0, "key": "k", "padding-min": 2, "padding-max": 7,
	}, &in))
	require.NotNil(t, in.PaddingMin)
	require.NotNil(t, in.PaddingMax)
	assert.Equal(t, 2, *in.PaddingMin)
	assert.Equal(t, 7, *in.PaddingMax)

	var out outbound.SudokuOption
	dec = structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	require.NoError(t, dec.Decode(map[string]any{
		"name": "sudoku-out", "server": "127.0.0.1", "port": 443, "key": "k", "padding-min": 2, "padding-max": 7,
	}, &out))
	require.NotNil(t, out.PaddingMin)
	require.NotNil(t, out.PaddingMax)
	assert.Equal(t, 2, *out.PaddingMin)
	assert.Equal(t, 7, *out.PaddingMax)
}

func TestSudokuLegacyPadding(t *testing.T) {
	p := func(v int) *int { return &v }
	base := inbound.BaseOption{NameStr: "sudoku_inbound", Listen: "127.0.0.1", Port: "0"}

	_, err := inbound.NewSudoku(&inbound.SudokuOption{BaseOption: base, Key: "k", PaddingMin: p(2), PaddingMax: p(7)})
	assert.NoError(t, err)
	out, err := outbound.NewSudoku(outbound.SudokuOption{Name: "sudoku_outbound", Server: "127.0.0.1", Port: 443, Key: "k", PaddingMin: p(2), PaddingMax: p(7)})
	if assert.NoError(t, err) {
		_ = out.Close()
	}

	// The pair is checked as before padding-rate, not skipped.
	_, err = inbound.NewSudoku(&inbound.SudokuOption{BaseOption: base, Key: "k", PaddingMax: p(101)})
	assert.ErrorContains(t, err, "padding-max must be between 0 and 100")
	_, err = outbound.NewSudoku(outbound.SudokuOption{Name: "sudoku_outbound", Server: "127.0.0.1", Port: 443, Key: "k", PaddingMin: p(20), PaddingMax: p(10)})
	assert.ErrorContains(t, err, "padding-max (10) must be >= padding-min (20)")
}
