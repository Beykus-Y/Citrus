package main

import (
	"math"
	"sort"
)

// Statistics of the revision comparison (revs.go): a paired t-interval on the
// logarithms of the ratios. The repetitions are paired because the revisions
// of one repetition run right after each other, so a slow change of the host
// hits them alike; the logarithm makes a ratio of 2 and one of 1/2 the same
// distance from no change.

// pairedRatio is the estimate of candidate/reference over the repetitions.
type pairedRatio struct {
	N     int     `json:"n"`     // pairs with a usable value on both sides
	Ratio float64 `json:"ratio"` // geometric mean of the ratios
	Lo    float64 `json:"lo"`    // 95% confidence interval; 0 and +Inf (JSON: 0, 0) with fewer than 3 pairs
	Hi    float64 `json:"hi"`
	P     float64 `json:"p"` // two-sided p-value of "no change"; 1 with fewer than 3 pairs
}

// minPairs is the fewest pairs an interval is computed from. With two, the
// t factor is 12.7: the interval says nothing.
const minPairs = 3

func (r pairedRatio) hasCI() bool { return r.N >= minPairs }

// pairRatios computes the estimate from the values of the same repetitions.
// The caller leaves out pairs that have no positive value on either side.
func pairRatios(ref, cand []float64) pairedRatio {
	n := len(ref)
	r := pairedRatio{N: n, P: 1}
	if n == 0 {
		return r
	}
	logs := make([]float64, n)
	var sum float64
	for i := range ref {
		logs[i] = math.Log(cand[i] / ref[i])
		sum += logs[i]
	}
	mean := sum / float64(n)
	r.Ratio = math.Exp(mean)
	if n < minPairs {
		r.Hi = math.Inf(1)
		return r
	}
	var ss float64
	for _, l := range logs {
		ss += (l - mean) * (l - mean)
	}
	se := math.Sqrt(ss/float64(n-1)) / math.Sqrt(float64(n))
	h := tQuantile(0.975, float64(n-1)) * se
	r.Lo, r.Hi = math.Exp(mean-h), math.Exp(mean+h)
	switch {
	case se > 0:
		r.P = 2 * tTail(math.Abs(mean/se), float64(n-1))
	case mean != 0:
		r.P = 0
	}
	return r
}

// tTail is P(T > t) of Student's t distribution with df degrees of freedom,
// t >= 0.
func tTail(t, df float64) float64 {
	return regBeta(df/(df+t*t), df/2, 0.5) / 2
}

// tQuantile inverts the distribution function for p in (0.5, 1).
func tQuantile(p, df float64) float64 {
	lo, hi := 0.0, 1.0
	for tTail(hi, df) > 1-p {
		hi *= 2
	}
	for range 100 {
		mid := (lo + hi) / 2
		if tTail(mid, df) > 1-p {
			lo = mid
		} else {
			hi = mid
		}
	}
	return (lo + hi) / 2
}

// regBeta is the regularized incomplete beta function I_x(a, b), by its
// continued fraction (Lentz's method).
func regBeta(x, a, b float64) float64 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	if x > (a+1)/(a+b+2) {
		return 1 - regBeta(1-x, b, a)
	}
	la, _ := math.Lgamma(a)
	lb, _ := math.Lgamma(b)
	lab, _ := math.Lgamma(a + b)
	front := math.Exp(lab-la-lb+a*math.Log(x)+b*math.Log(1-x)) / a
	const tiny = 1e-300
	c, d := 1.0, 0.0
	f := 1.0
	for i := 0; i < 500; i++ {
		m := float64(i / 2)
		var num float64
		switch {
		case i == 0:
			num = 1
		case i%2 == 0:
			num = m * (b - m) * x / ((a + 2*m - 1) * (a + 2*m))
		default:
			num = -(a + m) * (a + b + m) * x / ((a + 2*m) * (a + 2*m + 1))
		}
		d = 1 + num*d
		if math.Abs(d) < tiny {
			d = tiny
		}
		d = 1 / d
		c = 1 + num/c
		if math.Abs(c) < tiny {
			c = tiny
		}
		f *= c * d
		if math.Abs(1-c*d) < 1e-14 {
			break
		}
	}
	return front * (f - 1)
}

// benjaminiHochberg returns the adjusted p-values (q) of a family of tests:
// calling everything with q < 0.05 a change keeps the expected share of false
// ones among them under 5%. A comparison has a few hundred metrics; at p <
// 0.05 alone, one in twenty of those that did not change would be reported.
func benjaminiHochberg(p []float64) []float64 {
	idx := make([]int, len(p))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return p[idx[a]] < p[idx[b]] })
	q := make([]float64, len(p))
	low := 1.0
	for i := len(idx) - 1; i >= 0; i-- {
		low = min(low, p[idx[i]]*float64(len(p))/float64(i+1))
		q[idx[i]] = low
	}
	return q
}
