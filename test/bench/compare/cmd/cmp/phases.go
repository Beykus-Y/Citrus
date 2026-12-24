package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"syscall"
	"time"
)

// Phases of the revision comparison besides those of the server comparison
// (measure.go): cold and warm connections, reload and shutdown.

// coldResult: time to first byte of the first connection of a client that has
// just started (on REALITY, TLS and QUIC: with nothing cached or open), and
// of the next ones of the same client. On TCP protocols a warm connection
// still makes a handshake of its own; on XHTTP, Hysteria2, TUIC and AnyTLS it
// is a new stream of the connection that is already there.
type coldResult struct {
	Cold       []float64 `json:"cold_ms"` // every sample, in order
	Warm       []float64 `json:"warm_ms"`
	ColdP50    float64   `json:"cold_p50_ms"`
	WarmP50    float64   `json:"warm_p50_ms"`
	Errors     int       `json:"errors"`
	FirstError string    `json:"first_error,omitempty"`
}

const warmPerCold = 5

func (r *runner) cold(clients int) *coldResult {
	res := &coldResult{}
	var errs errBox
	var cold, warm []time.Duration
	const port = 1082
	for i := 0; i < clients; i++ {
		stop, err := startClient(r.o, "cold", clientConfig(r.m, r.o.proto, serverIP, serverPort, port), port)
		if err != nil {
			errs.add(err)
			continue
		}
		c := &runner{o: r.o, d: newDialer(port, r.roots), res: r.res}
		for j := 0; j <= warmPerCold; j++ {
			d, err := c.request()
			if err != nil {
				errs.add(err)
				break
			}
			if j == 0 {
				cold = append(cold, d)
			} else {
				warm = append(warm, d)
			}
		}
		stop()
	}
	ms := func(v []time.Duration) (out []float64) {
		for _, d := range v {
			out = append(out, float64(d)/1e6)
		}
		return
	}
	res.Cold, res.Warm = ms(cold), ms(warm)
	res.ColdP50, res.WarmP50 = pct(cold, 0.5), pct(warm, 0.5)
	res.Errors, res.FirstError = errs.n, errs.first
	if res.Errors > 0 {
		r.anomaly("cold: %d errors, first: %s", res.Errors, res.FirstError)
	}
	return res
}

// lifeResult: the server is told to reload its configuration, then to stop,
// with idle tunnels open.
type lifeResult struct {
	Tunnels int `json:"tunnels"`
	// ReloadMs is how long PUT /configs?force=true took to answer, ReadyMs
	// from that request until the first new connection made after the answer
	// worked. One is tried every 5 ms all the while; ReloadFailed counts
	// those that failed.
	ReloadMs     float64 `json:"reload_ms"`
	ReadyMs      float64 `json:"reload_ready_ms"`
	ReloadFailed int     `json:"reload_failed_requests"`
	Survived     int     `json:"reload_tunnels_survived"`
	// ShutdownMs is from SIGTERM until the process was gone.
	ShutdownMs float64 `json:"shutdown_ms"`
	FirstError string  `json:"first_error,omitempty"`
}

func (r *runner) life(tunnels int) *lifeResult {
	res := &lifeResult{}
	fail := func(what string, err error) {
		if res.FirstError == "" {
			res.FirstError = what + ": " + err.Error()
		}
		r.anomaly("%s: %v", what, err)
	}
	var conns []net.Conn
	var mu sync.Mutex
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < tunnels; i += 16 {
				c, err := r.openIdle()
				mu.Lock()
				if err != nil {
					fail("tunnel before the reload", err)
				} else {
					conns = append(conns, c)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	res.Tunnels = len(conns)
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()

	t0 := time.Now()
	reloaded := make(chan error, 1)
	go func() {
		// no path: the configuration file the server was started with
		err := r.api().call(http.MethodPut, "/configs?force=true", `{}`)
		res.ReloadMs = float64(time.Since(t0)) / 1e6
		reloaded <- err
	}()
	// A new connection every 5 ms, not one after the other: one that meets the
	// closed listener is retried by the client only after a second.
	var rerr error
	var probes sync.WaitGroup
	answered := false
	ready := make(chan float64, 1)
wait:
	for time.Since(t0) < 30*time.Second {
		if !answered {
			select {
			case rerr = <-reloaded:
				answered = true
			default:
			}
		}
		after := answered
		probes.Add(1)
		go func() {
			defer probes.Done()
			if _, err := r.request(); err != nil {
				mu.Lock()
				res.ReloadFailed++
				mu.Unlock()
			} else if after {
				select {
				case ready <- float64(time.Since(t0)) / 1e6:
				default:
				}
			}
		}()
		select {
		case res.ReadyMs = <-ready:
			break wait
		case <-time.After(5 * time.Millisecond):
		}
	}
	probes.Wait()
	if !answered {
		rerr = <-reloaded
	}
	if rerr != nil {
		fail("reload", rerr)
		res.ReloadMs, res.ReadyMs = 0, 0
	} else if res.ReadyMs == 0 {
		fail("reload", fmt.Errorf("no connection worked for 30s"))
	}
	for _, c := range conns {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("x")); err != nil {
			continue
		}
		if _, err := io.ReadFull(c, make([]byte, 1)); err == nil {
			res.Survived++
		}
	}

	pids := r.o.serverCG.pids()
	if len(pids) == 0 {
		fail("shutdown", fmt.Errorf("no server process"))
		return res
	}
	t0 = time.Now()
	for _, pid := range pids {
		p, err := os.FindProcess(pid)
		if err == nil {
			err = p.Signal(syscall.SIGTERM)
		}
		if err != nil {
			fail("shutdown", err)
			return res
		}
	}
	for len(r.o.serverCG.pids()) > 0 {
		if time.Since(t0) > 60*time.Second {
			fail("shutdown", fmt.Errorf("still running 60s after SIGTERM"))
			return res
		}
		time.Sleep(time.Millisecond)
	}
	res.ShutdownMs = float64(time.Since(t0)) / 1e6
	return res
}
