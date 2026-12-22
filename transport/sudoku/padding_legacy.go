package sudoku

import "fmt"

// Citrus still reads padding-min and padding-max, which padding-rate
// replaced upstream (MetaCubeX/mihomo 148bb6b). The option decoders skip a
// key they do not know and padding-rate defaults to 0, so without this a
// config written for them, the Mikan panel's among them, would stop padding
// without a word.

// The padding-min and padding-max defaults before padding-rate.
const (
	legacyPaddingMin = 10
	legacyPaddingMax = 30
)

// ResolvePaddingRate returns the padding-rate of a config that may set the
// legacy padding-min and padding-max (percent, 0-100) instead. padding-rate
// wins when it is set. Otherwise the pair resolves as it used to, defaults
// included, and padding-max becomes the rate: a write now draws its padding
// probability from [0, rate], so padding-min has no counterpart. legacy
// reports that the pair set the rate.
func ResolvePaddingRate(rate float64, min, max *int) (_ float64, legacy bool, err error) {
	if rate != 0 || min == nil && max == nil {
		return rate, false, nil
	}
	pMin := DerefInt(min, legacyPaddingMin)
	pMax := DerefInt(max, legacyPaddingMax)
	switch {
	case min == nil && pMax < pMin:
		pMin = pMax
	case max == nil && pMax < pMin:
		pMax = pMin
	}
	if pMin < 0 || pMin > 100 {
		return 0, true, fmt.Errorf("padding-min must be between 0 and 100, got %d", pMin)
	}
	if pMax < 0 || pMax > 100 {
		return 0, true, fmt.Errorf("padding-max must be between 0 and 100, got %d", pMax)
	}
	if pMax < pMin {
		return 0, true, fmt.Errorf("padding-max (%d) must be >= padding-min (%d)", pMax, pMin)
	}
	return float64(pMax) / 100, true, nil
}
