package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// writeRun writes one run of server on proto with the given single-stream
// upload (MB/s); mbps 0 is a run without that number.
func writeRun(t *testing.T, dir, server, proto string, rep int, mbps float64) {
	t.Helper()
	r := result{Server: server, Proto: proto, Rep: rep, Bulk: map[string]*bulkResult{}}
	if mbps > 0 {
		r.Bulk["ul1"] = &bulkResult{Streams: 1, MBps: mbps, Bytes: int64(mbps * 1e6)}
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "runs"), 0o755); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("%s-%s-rep%d.json", server, proto, rep)
	if err := os.WriteFile(filepath.Join(dir, "runs", name), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func gateRetry(t *testing.T, dir string) (string, error) {
	t.Helper()
	base := filepath.Join(dir, "baseline.json")
	bl := `{"tolerance": 0.2, "ratios": {"reality": {"ul1_mbps": 1.5}, "trojan": {"ul1_mbps": 1.5}}}`
	if err := os.WriteFile(base, []byte(bl), 0o644); err != nil {
		t.Fatal(err)
	}
	retry := filepath.Join(dir, "retry.txt")
	err := cmdGate([]string{"-dir", dir, "-baseline", base, "-retry", retry})
	b, rerr := os.ReadFile(retry)
	if rerr != nil {
		t.Fatal(rerr)
	}
	return string(b), err
}

// A ratio below the gate names its protocol for a second measurement, and
// the gate on all four repetitions passes when the new ones are normal.
func TestGateRetryRatio(t *testing.T) {
	dir := t.TempDir()
	for rep, v := range []float64{300, 330} { // ratio 315/300 = 1.05, 30% below 1.5
		writeRun(t, dir, "citrus", "reality", rep+1, v)
		writeRun(t, dir, "mihomo", "reality", rep+1, 300)
	}
	for rep := 1; rep <= 2; rep++ {
		writeRun(t, dir, "citrus", "trojan", rep, 600)
		writeRun(t, dir, "mihomo", "trojan", rep, 400)
	}
	retry, err := gateRetry(t, dir)
	if err == nil {
		t.Fatal("the gate passed a ratio 30% below the baseline")
	}
	if retry != "reality\n" {
		t.Fatalf("retry %q, want %q", retry, "reality\n")
	}

	// repetitions 3 and 4 of reality: medians 465 and 305, ratio 1.52
	writeRun(t, dir, "citrus", "reality", 3, 600)
	writeRun(t, dir, "citrus", "reality", 4, 640)
	writeRun(t, dir, "mihomo", "reality", 3, 310)
	writeRun(t, dir, "mihomo", "reality", 4, 320)
	retry, err = gateRetry(t, dir)
	if err != nil {
		t.Fatalf("gate on four repetitions: %v", err)
	}
	if retry != "" {
		t.Fatalf("retry %q after a passing gate", retry)
	}
}

// A run of Citrus without a number is a failure that a second measurement
// does not get to hide: nothing is named for it.
func TestGateRetryMissingCitrusValue(t *testing.T) {
	dir := t.TempDir()
	for rep := 1; rep <= 2; rep++ {
		writeRun(t, dir, "citrus", "reality", rep, 300) // ratio 1.0: fails
		writeRun(t, dir, "mihomo", "reality", rep, 300)
		writeRun(t, dir, "citrus", "trojan", rep, 0) // no value
		writeRun(t, dir, "mihomo", "trojan", rep, 400)
	}
	retry, err := gateRetry(t, dir)
	if err == nil {
		t.Fatal("the gate passed without a Citrus value")
	}
	if retry != "" {
		t.Fatalf("retry %q with a missing Citrus value", retry)
	}
}

func runGate(t *testing.T, dir string) (string, error) {
	t.Helper()
	base := filepath.Join(dir, "baseline.json")
	bl := `{"tolerance": 0.2, "ratios": {"reality": {"ul1_mbps": 1.5}, "trojan": {"ul1_mbps": 1.5}}}`
	if err := os.WriteFile(base, []byte(bl), 0o644); err != nil {
		t.Fatal(err)
	}
	summary := filepath.Join(dir, "summary.md")
	os.Remove(summary)
	err := cmdGate([]string{"-dir", dir, "-baseline", base, "-summary", summary})
	b, rerr := os.ReadFile(summary)
	if rerr != nil {
		t.Fatal(rerr)
	}
	return string(b), err
}

// A protocol of the baseline that nobody measured (the client did not start,
// both servers failed) is not a pass.
func TestGateBaselineProtocolNotMeasured(t *testing.T) {
	dir := t.TempDir()
	for rep := 1; rep <= 2; rep++ {
		writeRun(t, dir, "citrus", "trojan", rep, 600)
		writeRun(t, dir, "mihomo", "trojan", rep, 400)
	}
	if _, err := runGate(t, dir); err == nil {
		t.Fatal("the gate passed without a single reality run")
	}
}

// Nor is a protocol whose runs all came back without the number.
func TestGateNoValueOnEitherSide(t *testing.T) {
	dir := t.TempDir()
	for rep := 1; rep <= 2; rep++ {
		writeRun(t, dir, "citrus", "trojan", rep, 600)
		writeRun(t, dir, "mihomo", "trojan", rep, 400)
		writeRun(t, dir, "citrus", "reality", rep, 0)
		writeRun(t, dir, "mihomo", "reality", rep, 0)
	}
	if _, err := runGate(t, dir); err == nil {
		t.Fatal("the gate passed with no reality value on either side")
	}
}

// One repetition of Citrus that fails is not covered up by the one that
// worked.
func TestGateFailedRepetition(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"reality", "trojan"} {
		for rep := 1; rep <= 2; rep++ {
			writeRun(t, dir, "mihomo", p, rep, 400)
			mbps := 640.0
			if p == "reality" && rep == 1 {
				mbps = 0
			}
			writeRun(t, dir, "citrus", p, rep, mbps)
		}
	}
	if _, err := runGate(t, dir); err == nil {
		t.Fatal("the gate passed although a Citrus repetition has no value")
	}
}
