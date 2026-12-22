package inbound_test

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/authevent"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/fallback"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Citrus: version 2 relays to its fallback under the limits of version 1
// and reports rejected handshakes as auth events.

// sudokuV2Fallback is the fallback of these tests; the test tunnel serves it.
const sudokuV2Fallback = "127.0.0.1:8443"

// sudokuV2Probe is a TLS record: its first byte is outside the alphabet of
// the handshake, which fails on it.
var sudokuV2Probe = []byte("\x16\x03\x01\x00\x05hello")

// startSudokuV2Fallback starts a version 2 inbound and returns the
// connections that reach its fallback.
func startSudokuV2Fallback(t *testing.T, httpMask bool) (*inbound.Sudoku, netip.AddrPort, <-chan net.Conn) {
	t.Helper()
	options, _ := sudokuV2Options()
	options.BaseOption = inbound.BaseOption{NameStr: "sudoku_v2_fallback", Listen: "127.0.0.1", Port: "0"}
	options.Fallback = sudokuV2Fallback
	options.UDPMode = "off"
	if httpMask {
		options.HTTPMaskOptions = &inbound.SudokuHTTPMaskOptions{}
	}
	in, err := inbound.NewSudoku(&options)
	require.NoError(t, err)

	backends := make(chan net.Conn, fallback.MaxPerSource+8)
	tunnel := NewHttpTestTunnel()
	t.Cleanup(func() { _ = tunnel.Close() })
	tunnel.HandleTCPConnFn = func(conn net.Conn, metadata *C.Metadata) {
		if metadata.RemoteAddress() != sudokuV2Fallback {
			_ = conn.Close()
			return
		}
		backends <- conn
	}
	require.True(t, listenV2(t, in, tunnel))
	t.Cleanup(func() { _ = in.Close() })
	addrPort, err := netip.ParseAddrPort(in.Address())
	require.NoError(t, err)
	return in, addrPort, backends
}

func dialSudokuV2(t *testing.T, addrPort netip.AddrPort, send []byte) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addrPort.String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	if len(send) > 0 {
		_, err = c.Write(send)
		require.NoError(t, err)
	}
	return c
}

func waitFallback(t *testing.T, backends <-chan net.Conn) net.Conn {
	t.Helper()
	select {
	case c := <-backends:
		t.Cleanup(func() { _ = c.Close() })
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("no connection reached the fallback")
		return nil
	}
}

// requireClosed reads c until the server ends it, which must happen before
// the deadline.
func requireClosed(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := io.Copy(io.Discard, c)
	if err == nil {
		return // EOF
	}
	require.False(t, errors.Is(err, os.ErrDeadlineExceeded), msg)
}

func TestInboundSudokuV2_FallbackRejected(t *testing.T) {
	events := subscribeAuthEvents(t)
	in, addrPort, backends := startSudokuV2Fallback(t, false)

	c := dialSudokuV2(t, addrPort, sudokuV2Probe)
	e := waitAuthEvent(t, events, "sudoku", addrPort.String())
	assert.Equal(t, authevent.ReasonRejectedHandshake, e.Reason)
	assert.Equal(t, c.LocalAddr().String(), e.Remote)

	backend := waitFallback(t, backends)
	_ = backend.SetDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(sudokuV2Probe))
	_, err := io.ReadFull(backend, got)
	require.NoError(t, err)
	assert.Equal(t, sudokuV2Probe, got, "the fallback gets what the client sent")

	_, err = backend.Write([]byte("fallback"))
	require.NoError(t, err)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, len("fallback"))
	_, err = io.ReadFull(c, reply)
	require.NoError(t, err)
	assert.Equal(t, "fallback", string(reply))

	require.NoError(t, in.Close())
	requireClosed(t, c, "closing the inbound ends its fallback relays")
}

func TestInboundSudokuV2_FallbackSilent(t *testing.T) {
	events := subscribeAuthEvents(t)
	_, addrPort, backends := startSudokuV2Fallback(t, false)

	// A client that waits for the server to speak first meets the fallback,
	// as a probe of an SMTP port would, and tried no credentials.
	c := dialSudokuV2(t, addrPort, nil)
	backend := waitFallback(t, backends)
	_ = backend.SetDeadline(time.Now().Add(5 * time.Second))
	_, err := backend.Write([]byte("220 ready\r\n"))
	require.NoError(t, err)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "220 ready\r\n", line)

	time.Sleep(100 * time.Millisecond) // events are handed over asynchronously
drain:
	for {
		select {
		case e := <-events:
			assert.NotEqual(t, addrPort.String(), e.Local, "an auth event for a client that sent nothing")
		default:
			break drain
		}
	}
}

func TestInboundSudokuV2_FallbackPerSource(t *testing.T) {
	_, addrPort, backends := startSudokuV2Fallback(t, false)

	for i := 0; i < fallback.MaxPerSource; i++ {
		dialSudokuV2(t, addrPort, sudokuV2Probe)
		waitFallback(t, backends)
	}
	c := dialSudokuV2(t, addrPort, sudokuV2Probe)
	requireClosed(t, c, "a relay over the per-source cap must be refused")
	select {
	case <-backends:
		t.Fatal("a relay over the per-source cap reached the fallback")
	default:
	}
}

func TestInboundSudokuV2_HTTPHeaderLimit(t *testing.T) {
	_, addrPort, _ := startSudokuV2Fallback(t, true)

	c := dialSudokuV2(t, addrPort, nil)
	go func() {
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: "+strings.Repeat("a", 96<<10)+"\r\n\r\n")
	}()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	status, err := bufio.NewReader(c).ReadString('\n')
	require.NoError(t, err)
	assert.Contains(t, status, " 431 ", "a request header over the bound of HTTP inbounds")
}

// TestInboundAuthEvent_SudokuV2: a client with a key the inbound does not
// know, over TCP and over HTTP, where the session names no socket.
func TestInboundAuthEvent_SudokuV2(t *testing.T) {
	unknownKey, _ := session.GenerateKey()
	for _, httpMask := range []bool{false, true} {
		name := "tcp"
		if httpMask {
			name = "httpmask"
		}
		t.Run(name, func(t *testing.T) {
			events := subscribeAuthEvents(t)
			inboundOptions, outboundOptions := sudokuV2Options()
			inboundOptions.BaseOption = inbound.BaseOption{NameStr: "sudoku_v2_authevent", Listen: "127.0.0.1", Port: "0"}
			inboundOptions.UDPMode = "off"
			outboundOptions.UDPMode = "off"
			if httpMask {
				inboundOptions.HTTPMaskOptions = &inbound.SudokuHTTPMaskOptions{}
				outboundOptions.HTTPMaskOptions = &outbound.SudokuHTTPMaskOptions{Host: "example.com"}
			}
			in, err := inbound.NewSudoku(&inboundOptions)
			require.NoError(t, err)
			addrPort, tunnel := startAuthEventInbound(t, in)

			outboundOptions.Name = "sudoku_v2_authevent"
			outboundOptions.Server = addrPort.Addr().String()
			outboundOptions.Port = int(addrPort.Port())
			outboundOptions.Key = unknownKey
			outboundOptions.DialerForAPI = tunnel.NewDialer()
			outboundOptions.TunnelForAPI = tunnel
			out, err := outbound.NewSudoku(outboundOptions)
			require.NoError(t, err)
			defer out.Close()

			dialRejected(out)
			e := waitAuthEvent(t, events, "sudoku", addrPort.String())
			assert.Equal(t, authevent.ReasonRejectedHandshake, e.Reason)
			assert.NotEmpty(t, e.Remote)
		})
	}
}
