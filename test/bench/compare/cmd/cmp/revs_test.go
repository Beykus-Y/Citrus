package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func near(t *testing.T, what string, got, want, tol float64) {
	t.Helper()
	if math.Abs(got-want) > tol {
		t.Errorf("%s = %g, want %g", what, got, want)
	}
}

// Against the printed tables of Student's t distribution.
func TestTDistribution(t *testing.T) {
	for _, tc := range []struct{ df, q float64 }{{1, 12.7062}, {2, 4.30265}, {4, 2.77645}, {9, 2.26216}, {30, 2.04227}, {1000, 1.96234}} {
		near(t, "t quantile", tQuantile(0.975, tc.df), tc.q, 5e-5)
		near(t, "t tail", tTail(tc.q, tc.df), 0.025, 1e-6)
	}
	near(t, "t tail at 0", tTail(0, 5), 0.5, 1e-12)
}

func TestPairRatios(t *testing.T) {
	// logarithms of the ratios: ln 1.1, ln 1.2, ln 1.3 (by hand: mean 0.180002,
	// sd 0.083568, se 0.048248, t(2) 4.30265)
	r := pairRatios([]float64{100, 200, 50}, []float64{110, 240, 65})
	near(t, "ratio", r.Ratio, 1.197219, 1e-5)
	near(t, "lo", r.Lo, 0.972773, 1e-4)
	near(t, "hi", r.Hi, 1.473449, 1e-4)
	near(t, "p", r.P, 0.0651, 1e-3)
	// swapping the sides inverts the ratio and its interval
	s := pairRatios([]float64{110, 240, 65}, []float64{100, 200, 50})
	near(t, "inverse", s.Ratio*r.Ratio, 1, 1e-12)
	near(t, "inverse lo", s.Lo*r.Hi, 1, 1e-9)
	near(t, "same p", s.P, r.P, 1e-12)

	// the pairing takes out what hits both sides of a repetition
	p := pairRatios([]float64{100, 50, 200, 80}, []float64{90.1, 45, 179.8, 72})
	if p.Hi > 0.91 || p.Lo < 0.89 {
		t.Errorf("paired interval [%g, %g] around 0.9", p.Lo, p.Hi)
	}

	two := pairRatios([]float64{1, 1}, []float64{2, 2})
	if two.hasCI() || !math.IsInf(two.Hi, 1) || two.P != 1 {
		t.Errorf("two pairs claim an interval: %+v", two)
	}
	same := pairRatios([]float64{3, 4, 5}, []float64{3, 4, 5})
	if same.P != 1 || same.Lo != 1 || same.Hi != 1 {
		t.Errorf("identical values: %+v", same)
	}
}

func TestVerdict(t *testing.T) {
	est := func(lo, hi float64) pairedRatio { return pairedRatio{N: 5, Lo: lo, Hi: hi, Ratio: math.Sqrt(lo * hi)} }
	for _, tc := range []struct {
		lo, hi float64
		dir    int
		want   string
	}{
		{0.70, 0.88, 1, verdictRegression},
		{0.70, 0.95, 1, verdictWorse},
		{1.02, 1.30, 1, verdictBetter},
		{0.95, 1.06, 1, verdictSame},
		{0.70, 1.20, 1, verdictInconclusive},
		{0.99, 1.30, 1, verdictInconclusive},
		// lower is better: the same intervals the other way round
		{1.15, 1.40, -1, verdictRegression},
		{1.05, 1.40, -1, verdictWorse},
		{0.70, 0.95, -1, verdictBetter},
	} {
		if got := verdict(est(tc.lo, tc.hi), tc.dir, 0.1); got != tc.want {
			t.Errorf("[%g, %g] dir %d: %s, want %s", tc.lo, tc.hi, tc.dir, got, tc.want)
		}
	}
	if got := verdict(pairedRatio{N: 2, Ratio: 0.1}, 1, 0.1); got != verdictFew {
		t.Errorf("two pairs: %s", got)
	}
}

func TestBenjaminiHochberg(t *testing.T) {
	q := benjaminiHochberg([]float64{0.01, 0.04, 0.03, 0.5})
	for i, want := range []float64{0.04, 0.04 * 4 / 3, 0.04 * 4 / 3, 0.5} {
		near(t, "q", q[i], want, 1e-12)
	}
}

func revRuns(t *testing.T, dir string, a, b []float64) {
	t.Helper()
	for i := range a {
		writeRun(t, dir, "rev-A", "trojan", i+1, a[i])
	}
	for i := range b {
		writeRun(t, dir, "rev-B", "trojan", i+1, b[i])
	}
}

func revsReport(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	err := cmdRevs(append([]string{"-dir", dir}, args...))
	b, rerr := os.ReadFile(filepath.Join(dir, "revs.md"))
	if rerr != nil {
		t.Fatal(rerr)
	}
	return string(b), err
}

func TestRevsGate(t *testing.T) {
	steady := []float64{100, 104, 98, 101, 97}
	t.Run("regression", func(t *testing.T) {
		dir := t.TempDir()
		revRuns(t, dir, steady, []float64{70, 72, 69, 71, 68})
		md, err := revsReport(t, dir, "-gate", "A:B")
		if err == nil || !strings.Contains(err.Error(), "trojan ul1_mbps: REGRESSION, -30") {
			t.Fatalf("a drop of 30%%: %v", err)
		}
		if !strings.Contains(md, "**REGRESSION** *") {
			t.Fatal("the report does not mark it")
		}
		// the other way round it is an improvement
		if _, err := revsReport(t, dir, "-gate", "B:A"); err != nil {
			t.Fatalf("B:A: %v", err)
		}
	})
	t.Run("no change", func(t *testing.T) {
		dir := t.TempDir()
		revRuns(t, dir, steady, []float64{101, 103, 99, 100, 98})
		if md, err := revsReport(t, dir, "-gate", "A:B", "-strict"); err != nil || !strings.Contains(md, "1 no change") {
			t.Fatalf("%v\n%s", err, md)
		}
	})
	t.Run("noise is not a pass", func(t *testing.T) {
		dir := t.TempDir()
		revRuns(t, dir, steady, []float64{60, 140, 75, 130, 95})
		md, err := revsReport(t, dir, "-gate", "A:B")
		if err != nil {
			t.Fatalf("noise reported as a regression: %v", err)
		}
		if !strings.Contains(md, "1 inconclusive") {
			t.Fatalf("not reported as inconclusive:\n%s", md)
		}
		if _, err := revsReport(t, dir, "-gate", "A:B", "-strict"); err == nil {
			t.Fatal("-strict passed an inconclusive metric")
		}
	})
	t.Run("failed run", func(t *testing.T) {
		dir := t.TempDir()
		revRuns(t, dir, steady, []float64{101, 103, 99, 100, 98})
		b, _ := json.Marshal(result{Server: "rev-B", Proto: "trojan", Rep: 6, Error: "no traffic"})
		os.WriteFile(filepath.Join(dir, "runs", "rev-B-trojan-rep6.json"), b, 0o644)
		writeRun(t, dir, "rev-A", "trojan", 6, 100)
		md, err := revsReport(t, dir, "-gate", "A:B")
		if err == nil || !strings.Contains(err.Error(), "1 failed run") {
			t.Fatalf("a failed run passed: %v", err)
		}
		if !strings.Contains(md, "trojan / B / rep 6: no traffic") || !strings.Contains(md, "5 (1 left out)") {
			t.Fatalf("the failed run is not in the report:\n%s", md)
		}
	})
	t.Run("missing file", func(t *testing.T) {
		dir := t.TempDir()
		revRuns(t, dir, steady, []float64{101, 103, 99, 100})
		if _, err := revsReport(t, dir, "-gate", "A:B"); err == nil {
			t.Fatal("a repetition without a file passed")
		}
	})
	t.Run("candidate stalled once", func(t *testing.T) {
		dir := t.TempDir()
		revRuns(t, dir, steady, []float64{101, 103, 0, 100, 98})
		if _, err := revsReport(t, dir, "-gate", "A:B"); err == nil || !strings.Contains(err.Error(), verdictMissing) {
			t.Fatalf("a repetition without throughput was left out quietly: %v", err)
		}
		if _, err := revsReport(t, dir, "-gate", "B:A"); err != nil {
			t.Fatalf("the reference stalled, not the candidate: %v", err)
		}
	})
	t.Run("candidate without a value", func(t *testing.T) {
		dir := t.TempDir()
		revRuns(t, dir, steady, []float64{0, 0, 0, 0, 0})
		if _, err := revsReport(t, dir, "-gate", "A:B"); err == nil {
			t.Fatal("a candidate without a value passed")
		}
	})
}

func TestMemStats(t *testing.T) {
	const dump = "heap profile: 1: 2 [3: 4] @ heap/1048576\n# runtime.MemStats\n# Alloc = 5\n# TotalAlloc = %T\n# Mallocs = %M\n" +
		"# LastGC = %L\n# PauseNs = [%P]\n# NumGC = %N\n# NumForcedGC = 0\n# GCCPUFraction = %F\n"
	parse := func(kv ...string) memStats {
		t.Helper()
		m, err := parseMemStats(strings.NewReader(strings.NewReplacer(kv...).Replace(dump)))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	start := time.Unix(1000, 0)
	a := parse("%T", "1000", "%M", "10", "%L", "1010000000000", "%P", "1000000 2000000 0 0", "%N", "2", "%F", "0.01")
	b := parse("%T", "5000", "%M", "30", "%L", "1020000000000", "%P", "5000000 2000000 3000000 4000000", "%N", "5", "%F", "0.02")
	u := runtimeDelta(a, b, start, 2)
	if u.AllocBytes != 4000 || u.Allocs != 20 || u.GCs != 3 || u.GCPauseMs != 12 || u.GCPauseMax != 5 {
		t.Fatalf("%+v", u)
	}
	near(t, "GC CPU", u.GCCPUSec, 0.02*20*2-0.01*10*2, 1e-9)
	if _, err := parseMemStats(strings.NewReader("heap profile: 0\n")); err == nil {
		t.Fatal("a dump without MemStats parsed")
	}
}

func TestProcessStart(t *testing.T) {
	stat := "7 (a b) c) S 1 7 7 0 -1 4194560 1 0 0 0 1 2 0 0 20 0 9 0 12345 1 2"
	got := processStart(stat, "cpu 1\nbtime 1700000000\n")
	if want := time.Unix(1700000000, 0).Add(123450 * time.Millisecond); !got.Equal(want) {
		t.Fatalf("%v, want %v", got, want)
	}
}
