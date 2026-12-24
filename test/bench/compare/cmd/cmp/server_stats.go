package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// What the Go runtime of a mihomo or Citrus server says about itself, read
// through the external controller of the stock binary (/debug/pprof, mounted
// with log-level debug), and its open file descriptors from /proc.

type apiClient struct{ url, secret string }

func (a apiClient) do(method, path, body string) (*http.Response, error) {
	req, err := http.NewRequest(method, a.url+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.secret)
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		resp.Body.Close()
		return nil, fmt.Errorf("%s %s: %s %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

// call is do for a request whose answer does not matter.
func (a apiClient) call(method, path, body string) error {
	resp, err := a.do(method, path, body)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// memStats is the part of runtime.MemStats that
// /debug/pprof/allocs?debug=1 prints after the profile.
type memStats struct {
	TotalAlloc, Mallocs, NumGC uint64
	LastGC                     int64 // Unix ns
	GCCPUFraction              float64
	PauseNs                    []uint64 // the last 256 pauses, a ring: pause i of the process is at (i+255)%256
}

func parseMemStats(r io.Reader) (memStats, error) {
	var m memStats
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	seen := 0
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimPrefix(sc.Text(), "# "), " = ")
		if !ok || !strings.HasPrefix(sc.Text(), "# ") {
			continue
		}
		var err error
		switch k {
		case "TotalAlloc":
			m.TotalAlloc, err = strconv.ParseUint(v, 10, 64)
		case "Mallocs":
			m.Mallocs, err = strconv.ParseUint(v, 10, 64)
		case "NumGC":
			m.NumGC, err = strconv.ParseUint(v, 10, 64)
		case "LastGC":
			m.LastGC, err = strconv.ParseInt(v, 10, 64)
		case "GCCPUFraction":
			m.GCCPUFraction, err = strconv.ParseFloat(v, 64)
		case "PauseNs":
			for _, f := range strings.Fields(strings.Trim(v, "[]")) {
				n, perr := strconv.ParseUint(f, 10, 64)
				if perr != nil {
					err = perr
					break
				}
				m.PauseNs = append(m.PauseNs, n)
			}
		default:
			continue
		}
		if err != nil {
			return m, fmt.Errorf("MemStats %s: %w", k, err)
		}
		seen++
	}
	if err := sc.Err(); err != nil {
		return m, err
	}
	if seen != 6 {
		return m, fmt.Errorf("MemStats: %d of 6 fields", seen)
	}
	return m, nil
}

// runtimeUse is what a window cost the Go runtime of the server.
type runtimeUse struct {
	AllocBytes uint64  `json:"alloc_bytes"`
	Allocs     uint64  `json:"allocs"`
	GCs        uint64  `json:"gcs"`
	GCPauseMs  float64 `json:"gc_pause_ms"`  // stop-the-world time, all GCs of the window
	GCPauseMax float64 `json:"gc_pause_max"` // ms
	// GCCPUSec is the CPU time of the GC between the last GC before the window
	// and the last one in it (GCCPUFraction counts whole cycles).
	GCCPUSec float64 `json:"gc_cpu_sec"`
}

// runtimeDelta is b - a. start is when the server process started, procs its
// GOMAXPROCS.
func runtimeDelta(a, b memStats, start time.Time, procs int) runtimeUse {
	u := runtimeUse{AllocBytes: b.TotalAlloc - a.TotalAlloc, Allocs: b.Mallocs - a.Mallocs, GCs: b.NumGC - a.NumGC}
	first := a.NumGC
	if n := uint64(len(b.PauseNs)); b.NumGC-first > n {
		first = b.NumGC - n // older pauses have been overwritten
	}
	for i := first; i < b.NumGC; i++ { // i counts from 0, GC number i+1
		ms := float64(b.PauseNs[i%uint64(len(b.PauseNs))]) / 1e6
		u.GCPauseMs += ms
		u.GCPauseMax = max(u.GCPauseMax, ms)
	}
	if !start.IsZero() {
		// GCCPUFraction is the share of the available CPU time (GOMAXPROCS
		// times the age of the process) the GC took up to the last cycle.
		cum := func(m memStats) float64 {
			if m.LastGC == 0 {
				return 0
			}
			return m.GCCPUFraction * time.Unix(0, m.LastGC).Sub(start).Seconds() * float64(procs)
		}
		u.GCCPUSec = max(0, cum(b)-cum(a))
	}
	return u
}

func (r *runner) memStats() (memStats, error) {
	resp, err := r.api().do(http.MethodGet, "/debug/pprof/allocs?debug=1", "")
	if err != nil {
		return memStats{}, err
	}
	defer resp.Body.Close()
	return parseMemStats(resp.Body)
}

func (r *runner) api() apiClient { return apiClient{r.o.api, r.o.apiSecret} }

// runtimeWindow starts a window; the returned func ends it. nil without an
// external controller, or when it does not answer.
func (r *runner) runtimeWindow(name string) func() *runtimeUse {
	if r.o.api == "" {
		return func() *runtimeUse { return nil }
	}
	a, err := r.memStats()
	if err != nil {
		r.anomaly("%s: server runtime: %v", name, err)
		return func() *runtimeUse { return nil }
	}
	return func() *runtimeUse {
		b, err := r.memStats()
		if err != nil {
			r.anomaly("%s: server runtime: %v", name, err)
			return nil
		}
		u := runtimeDelta(a, b, r.o.serverCG.startTime(), max(1, r.res.ServerCPUs))
		return &u
	}
}

// goroutines of the server, 0 if unknown.
func (r *runner) goroutines() int {
	if r.o.api == "" {
		return 0
	}
	resp, err := r.api().do(http.MethodGet, "/debug/pprof/goroutine?debug=1", "")
	if err != nil {
		r.anomaly("goroutines: %v", err)
		return 0
	}
	defer resp.Body.Close()
	var n int
	if _, err := fmt.Fscanf(resp.Body, "goroutine profile: total %d", &n); err != nil {
		r.anomaly("goroutines: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	return n
}

// fds is the number of open file descriptors of the cgroup's processes.
func (g cgroup) fds() (n int) {
	for _, pid := range g.pids() {
		d, err := os.Open(fmt.Sprintf("/proc/%d/fd", pid))
		if err != nil {
			continue
		}
		names, _ := d.Readdirnames(-1)
		d.Close()
		n += len(names)
	}
	return n
}

// startTime is when the first process of the cgroup started.
func (g cgroup) startTime() time.Time {
	pids := g.pids()
	if len(pids) == 0 {
		return time.Time{}
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pids[0]))
	if err != nil {
		return time.Time{}
	}
	boot, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	return processStart(string(stat), string(boot))
}

// processStart reads the start time from /proc/<pid>/stat (field 22, in
// clock ticks of 10 ms since boot) and the btime line of /proc/stat.
func processStart(stat, boot string) time.Time {
	// the command name, field 2, is in parentheses and may contain anything
	f := strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:])
	if len(f) < 20 {
		return time.Time{}
	}
	ticks, err := strconv.ParseInt(f[19], 10, 64)
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(boot, "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			if b, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Unix(b, 0).Add(time.Duration(ticks) * 10 * time.Millisecond)
			}
		}
	}
	return time.Time{}
}
