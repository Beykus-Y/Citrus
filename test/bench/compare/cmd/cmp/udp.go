package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

// udpResult is written by test/bench/cmd/udpsat (protocol tun-udp), which is
// built inside every compared revision: keep the two in sync. The comments on
// the fields are there.
type udpResult struct {
	Sources       int     `json:"sources"`
	BaseFDs       int     `json:"base_fds"`
	PeakFDs       int     `json:"peak_fds"`
	PeakGo        int     `json:"peak_goroutines"`
	PeakRSS       uint64  `json:"peak_rss"`
	EndSessions   int     `json:"end_sessions"`
	Delivered     float64 `json:"delivered"`
	BurstAlloc    uint64  `json:"burst_alloc_bytes"`
	NewP50        float64 `json:"new_session_p50_ms"`
	NewP95        float64 `json:"new_session_p95_ms"`
	NewP99        float64 `json:"new_session_p99_ms"`
	ActiveLoss    float64 `json:"active_loss"`
	ActiveP50     float64 `json:"active_p50_ms"`
	ActiveP99     float64 `json:"active_p99_ms"`
	DrainMs       float64 `json:"drain_ms"`
	DrainLeft     int     `json:"drain_left_fds"`
	SteadyPPS     float64 `json:"steady_pps"`
	SteadyCPUUs   float64 `json:"steady_cpu_us_per_packet"`
	SteadyAlloc   float64 `json:"steady_alloc_bytes_per_packet"`
	SteadyGCs     uint32  `json:"steady_gcs"`
	SteadyDropped int64   `json:"steady_restarts"`
}

// sinkUDPPorts echo ports from sinkPort up, so that one socket's receive
// buffer and reader are not the limit.
const sinkUDPPorts = 8

func serveUDPEcho() error {
	for i := 0; i < sinkUDPPorts; i++ {
		c, err := net.ListenUDP("udp", &net.UDPAddr{Port: sinkPort + i})
		if err != nil {
			return err
		}
		c.SetReadBuffer(8 << 20)
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := c.ReadFromUDPAddrPort(buf)
				if err != nil {
					fmt.Fprintln(os.Stderr, "udp echo:", err)
					time.Sleep(10 * time.Millisecond)
					continue
				}
				c.WriteToUDPAddrPort(buf[:n], from)
			}
		}()
	}
	return nil
}

func udpM(f func(*udpResult) float64) func(*result) (float64, bool) {
	return func(r *result) (float64, bool) {
		if r.UDP == nil {
			return 0, false
		}
		return f(r.UDP), true
	}
}
