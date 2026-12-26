package sudoku

import (
	"strings"
	"testing"
)

func TestResolvePaddingRate(t *testing.T) {
	p := func(v int) *int { return &v }
	r := func(v float64) *float64 { return &v }
	for _, tc := range []struct {
		name     string
		rate     *float64
		min, max *int
		want     float64
		legacy   bool
		err      string
	}{
		{name: "nothing set", want: 0},
		{name: "padding-rate alone", rate: r(0.25), want: 0.25},
		{name: "padding-rate wins over the pair", rate: r(0.25), min: p(2), max: p(7), want: 0.25},
		{name: "an explicit 0 alone", rate: r(0), want: 0},
		{name: "an explicit 0 wins over the pair", rate: r(0), min: p(2), max: p(7), want: 0},
		{name: "an explicit 0 wins over padding-max", rate: r(0), max: p(7), want: 0},
		{name: "an explicit 0 wins over padding-min", rate: r(0), min: p(2), want: 0},
		{name: "the Mikan panel's pair", min: p(2), max: p(7), want: 0.07, legacy: true},
		{name: "padding-max alone", max: p(5), want: 0.05, legacy: true},
		{name: "padding-min alone keeps the default max", min: p(5), want: 0.30, legacy: true},
		{name: "padding-min alone above the default max", min: p(40), want: 0.40, legacy: true},
		{name: "zero padding", min: p(0), max: p(0), want: 0, legacy: true},
		{name: "full padding", max: p(100), want: 1, legacy: true},
		{name: "padding-min out of range", min: p(-1), max: p(7), legacy: true, err: "padding-min must be between 0 and 100"},
		{name: "padding-max out of range", max: p(101), legacy: true, err: "padding-max must be between 0 and 100"},
		{name: "padding-max below padding-min", min: p(20), max: p(10), legacy: true, err: "padding-max (10) must be >= padding-min (20)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, legacy, err := ResolvePaddingRate(tc.rate, tc.min, tc.max)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want || legacy != tc.legacy {
				t.Fatalf("got (%v, %v), want (%v, %v)", got, legacy, tc.want, tc.legacy)
			}
			// The rate must reach the obfs layer as the old padding-max did.
			if legacy && tc.max != nil {
				if pm := (&ProtocolConfig{PaddingRate: got}).paddingMax(); pm != *tc.max {
					t.Fatalf("paddingMax() = %d, want %d", pm, *tc.max)
				}
			}
		})
	}
}
