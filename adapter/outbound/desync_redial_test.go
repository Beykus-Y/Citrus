package outbound

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"

	"github.com/Nemu-x/desync"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakedConn stands for the *desync.Conn of a connection. Like the library it
// takes an incomplete hello without sending it, and fails the write that
// completes the hello with err.
type fakedConn struct {
	net.Conn
	need int // bytes of the hello
	err  error
	got  []byte
	sent bool
	// answer runs while the hello is being written, when the server has it.
	answer func()
}

func (c *fakedConn) FakeTTL() (int, bool) {
	if c.sent {
		return 3, false
	}
	return 0, false
}

func (c *fakedConn) Write(p []byte) (int, error) {
	if c.sent {
		return c.Conn.Write(p)
	}
	c.got = append(c.got, p...)
	if len(c.got) < c.need {
		return len(p), nil
	}
	c.sent = true
	if c.answer != nil {
		c.answer()
	}
	if c.err != nil {
		_ = c.Conn.Close()
		return 0, c.err
	}
	if _, err := c.Conn.Write(c.got); err != nil {
		return 0, err
	}
	return len(p), nil
}

func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	client, err = net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	server, err = ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

type redialLab struct {
	conn            *desyncConn
	server, server2 net.Conn
	client2         net.Conn
	dials, released atomic.Int32
	address         string
}

var testHello = append([]byte{tlsRecordHandshake, 3, 1}, bytes.Repeat([]byte("hello"), 100)...)

func newRedialLab(t *testing.T, first, second error) *redialLab {
	t.Helper()
	l := &redialLab{}
	client, server := tcpPair(t)
	l.server = server
	l.client2, l.server2 = tcpPair(t)
	l.conn = &desyncConn{Conn: &fakedConn{Conn: client, need: len(testHello), err: first}, socket: client}
	l.conn.redial = &desyncRedial{
		changed: make(chan struct{}),
		track:   func(net.Conn) func() { return func() { l.released.Add(1) } },
		dial: func(_ context.Context, address string) (net.Conn, net.Conn, error) {
			l.dials.Add(1)
			l.address = address
			return &fakedConn{Conn: l.client2, need: len(testHello), err: second}, l.client2, nil
		},
	}
	return l
}

func readAllFrom(t *testing.T, c net.Conn) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	require.NoError(t, err)
	return b
}

func TestDesyncRedialSendsHelloOnce(t *testing.T) {
	early, later := []byte("early data"), []byte("application data")
	for name, writes := range map[string][][]byte{
		"one write":      {testHello},
		"hello in parts": {testHello[:1], testHello[1:7], testHello[7:]},
		"with more":      {testHello[:9], append(append([]byte(nil), testHello[9:]...), early...)},
	} {
		t.Run(name, func(t *testing.T) {
			l := newRedialLab(t, desync.ErrFakeReachedServer, nil)
			remote, local := l.conn.RemoteAddr().String(), l.conn.LocalAddr().String()
			// the server's answer to the decoy
			_, err := l.server.Write([]byte("answer to the decoy"))
			require.NoError(t, err)
			want := bytes.Join(append(writes, later), nil)
			for _, p := range append(writes, later) {
				n, err := l.conn.Write(p)
				require.NoError(t, err)
				require.Equal(t, len(p), n)
			}
			_, err = l.server2.Write([]byte("answer"))
			require.NoError(t, err)
			b := make([]byte, 64)
			n, err := l.conn.Read(b)
			require.NoError(t, err)
			assert.Equal(t, "answer", string(b[:n]), "only the second connection is read")

			assert.Equal(t, int32(1), l.dials.Load())
			assert.Equal(t, remote, l.address, "the same address, not the name")
			assert.NotEqual(t, local, l.conn.LocalAddr().String(), "a new socket")
			require.NoError(t, l.conn.CloseWrite())
			assert.Equal(t, want, readAllFrom(t, l.server2), "every byte once")
			_ = l.server.SetReadDeadline(time.Now().Add(5 * time.Second))
			first, _ := io.ReadAll(l.server) // closed with the answer unread: a reset
			assert.Empty(t, first)
			require.NoError(t, l.conn.Close())
			_ = l.conn.Close()
			assert.Equal(t, int32(1), l.released.Load())
		})
	}
}

// A read that is waiting while the hello is written gets the second
// connection's data, and nothing of the first one.
func TestDesyncRedialPendingRead(t *testing.T) {
	l := newRedialLab(t, desync.ErrFakeReachedServer, nil)
	dial := l.conn.redial.dial
	l.conn.redial.dial = func(ctx context.Context, address string) (net.Conn, net.Conn, error) {
		time.Sleep(50 * time.Millisecond) // the read is dropped and waits
		return dial(ctx, address)
	}
	got := make(chan string, 1)
	go func() {
		b := make([]byte, 64)
		n, err := l.conn.Read(b)
		if err != nil {
			got <- err.Error()
			return
		}
		got <- string(b[:n])
	}()
	time.Sleep(20 * time.Millisecond)
	_, err := l.conn.Write(testHello)
	require.NoError(t, err)
	_, err = l.server2.Write([]byte("answer"))
	require.NoError(t, err)
	assert.Equal(t, "answer", <-got)
}

func TestDesyncRedialOnlyOnce(t *testing.T) {
	l := newRedialLab(t, desync.ErrFakeReachedServer, desync.ErrFakeReachedServer)
	_, err := l.conn.Write(testHello)
	assert.ErrorIs(t, err, desync.ErrFakeReachedServer)
	_, err = l.conn.Write(testHello)
	assert.Error(t, err)
	assert.Equal(t, int32(1), l.dials.Load())
}

// failingConn accepts some bytes and then fails.
type failingConn struct {
	net.Conn
	accepts int
}

func (c *failingConn) Write(p []byte) (int, error) {
	n, _ := c.Conn.Write(p[:min(c.accepts, len(p))])
	return n, syscall.EPIPE
}

// When the second connection breaks after data that follows the hello was
// sent, the caller must see that some of it left.
func TestDesyncRedialReportsWhatWasSent(t *testing.T) {
	early := []byte("early data")
	first, last := testHello[:9], append(append([]byte(nil), testHello[9:]...), early...)
	for name, tc := range map[string]struct{ accepts, want int }{
		"nothing":            {0, 0},
		"earlier write only": {5, 0},
		"part of the hello":  {20, 11},
		"part of the data":   {len(testHello) + 4, len(last) - len(early) + 4},
	} {
		t.Run(name, func(t *testing.T) {
			l := newRedialLab(t, desync.ErrFakeReachedServer, nil)
			l.conn.redial.dial = func(context.Context, string) (net.Conn, net.Conn, error) {
				l.dials.Add(1)
				return &failingConn{l.client2, tc.accepts}, l.client2, nil
			}
			_, err := l.conn.Write(first)
			require.NoError(t, err)
			n, err := l.conn.Write(last)
			assert.ErrorIs(t, err, syscall.EPIPE)
			assert.Equal(t, tc.want, n)
			_, err = l.conn.Write(last)
			assert.Error(t, err)
			assert.Equal(t, int32(1), l.dials.Load())
		})
	}
}

func TestDesyncRedialFailedDial(t *testing.T) {
	l := newRedialLab(t, desync.ErrFakeReachedServer, nil)
	l.conn.redial.dial = func(context.Context, string) (net.Conn, net.Conn, error) {
		l.dials.Add(1)
		return nil, nil, syscall.ECONNREFUSED
	}
	_, err := l.server.Write([]byte("answer to the decoy"))
	require.NoError(t, err)
	read := make(chan error, 1)
	_, err = l.conn.Write(testHello)
	assert.ErrorIs(t, err, desync.ErrFakeReachedServer)
	assert.ErrorIs(t, err, syscall.ECONNREFUSED)
	go func() { _, err := l.conn.Read(make([]byte, 64)); read <- err }()
	assert.Error(t, <-read, "the answer to the decoy is not handed out")
	_, err = l.conn.Write(testHello)
	assert.Error(t, err)
	assert.Equal(t, int32(1), l.dials.Load())
}

func TestDesyncNoRedial(t *testing.T) {
	for name, cause := range map[string]error{
		"reset": syscall.ECONNRESET, "timeout": os.ErrDeadlineExceeded, "closed": net.ErrClosed,
		"busy": desync.ErrFakeBusy, "prefix": desync.ErrFakePrefix, "eof": io.EOF,
	} {
		t.Run(name, func(t *testing.T) {
			l := newRedialLab(t, cause, nil)
			_, err := l.conn.Write(testHello)
			assert.ErrorIs(t, err, cause)
			assert.Zero(t, l.dials.Load())
		})
	}
	t.Run("application has read", func(t *testing.T) {
		l := newRedialLab(t, desync.ErrFakeReachedServer, nil)
		_, err := l.server.Write([]byte("greeting"))
		require.NoError(t, err)
		_, err = l.conn.Read(make([]byte, 8))
		require.NoError(t, err)
		_, err = l.conn.Write(testHello)
		assert.ErrorIs(t, err, desync.ErrFakeReachedServer)
		assert.Zero(t, l.dials.Load())
	})
	t.Run("after the hello", func(t *testing.T) {
		l := newRedialLab(t, nil, nil)
		_, err := l.conn.Write(testHello)
		require.NoError(t, err)
		first := l.conn.Conn.(*fakedConn)
		first.sent, first.err = false, desync.ErrFakeReachedServer // cannot happen
		_, err = l.conn.Write([]byte("application data"))
		assert.ErrorIs(t, err, desync.ErrFakeReachedServer)
		assert.Zero(t, l.dials.Load())
	})
	t.Run("not TLS", func(t *testing.T) {
		l := newRedialLab(t, desync.ErrFakeReachedServer, nil)
		_, _ = l.conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		assert.True(t, l.conn.ReaderReplaceable())
		_, err := l.conn.Write(testHello)
		assert.ErrorIs(t, err, desync.ErrFakeReachedServer)
		assert.Zero(t, l.dials.Load())
	})
}

func TestDesyncRedialIsBounded(t *testing.T) {
	for name, tc := range map[string]struct {
		stop func(*desyncConn)
		want error
	}{
		"deadline":           {func(c *desyncConn) { _ = c.SetDeadline(time.Now().Add(50 * time.Millisecond)) }, os.ErrDeadlineExceeded},
		"write deadline":     {func(c *desyncConn) { _ = c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)) }, os.ErrDeadlineExceeded},
		"deadline meanwhile": {func(c *desyncConn) { time.AfterFunc(50*time.Millisecond, func() { _ = c.SetDeadline(time.Now()) }) }, os.ErrDeadlineExceeded},
		"deadline is shorter": {func(c *desyncConn) {
			_ = c.SetDeadline(time.Now().Add(time.Hour))
			time.AfterFunc(50*time.Millisecond, func() { _ = c.SetWriteDeadline(time.Now()) })
		}, os.ErrDeadlineExceeded},
		"close": {func(c *desyncConn) { time.AfterFunc(50*time.Millisecond, func() { _ = c.Close() }) }, net.ErrClosed},
	} {
		t.Run(name, func(t *testing.T) {
			l := newRedialLab(t, desync.ErrFakeReachedServer, nil)
			let, cancelled := make(chan struct{}), make(chan struct{})
			l.conn.redial.dial = func(ctx context.Context, _ string) (net.Conn, net.Conn, error) {
				<-ctx.Done()
				close(cancelled)
				<-let
				return l.client2, l.client2, nil // connected too late
			}
			tc.stop(l.conn)
			start := time.Now()
			_, err := l.conn.Write(testHello)
			assert.ErrorIs(t, err, tc.want)
			assert.Less(t, time.Since(start), 3*time.Second)
			<-cancelled
			close(let)
			assert.Empty(t, readAllFrom(t, l.server2), "the late connection is closed unused")
		})
	}
	t.Run("deadlines reach the new socket", func(t *testing.T) {
		l := newRedialLab(t, desync.ErrFakeReachedServer, nil)
		require.NoError(t, l.conn.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
		_, err := l.conn.Write(testHello)
		require.NoError(t, err)
		_, err = l.conn.Read(make([]byte, 1))
		assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
	})
	t.Run("read deadline while dialing", func(t *testing.T) {
		l := newRedialLab(t, desync.ErrFakeReachedServer, nil)
		l.conn.redial.dial = func(ctx context.Context, _ string) (net.Conn, net.Conn, error) {
			<-ctx.Done()
			return nil, nil, ctx.Err()
		}
		written := make(chan struct{})
		go func() { defer close(written); _, _ = l.conn.Write(testHello) }()
		require.Eventually(t, func() bool {
			l.conn.redial.mu.Lock()
			defer l.conn.redial.mu.Unlock()
			return l.conn.redial.writing
		}, time.Second, time.Millisecond)
		require.NoError(t, l.conn.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
		_, err := l.conn.Read(make([]byte, 1))
		assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
		_ = l.conn.Close()
		<-written
	})
}

// The relay starts to read before the hello is written, and may take the
// socket for itself only when the connection is final.
func TestDesyncRedialRelay(t *testing.T) {
	const conns = 40
	var wg sync.WaitGroup
	for i := 0; i < conns; i++ {
		l := newRedialLab(t, desync.ErrFakeReachedServer, nil)
		app, accepted := tcpPair(t)
		assert.False(t, l.conn.ReaderReplaceable())
		assert.True(t, l.conn.ReaderPossiblyReplaceable())
		l.conn.Conn.(*fakedConn).answer = func() {
			_, _ = l.server.Write([]byte("answer to the decoy"))
			time.Sleep(5 * time.Millisecond) // the relay has read it
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			go N.Relay(accepted, N.NewExtendedConn(l.conn))
			go func() { _, _ = io.Copy(l.server2, l.server2); _ = l.server2.Close() }()
			payload := append(append([]byte(nil), testHello...), bytes.Repeat([]byte("data"), 50000)...)
			go func() {
				_, _ = app.Write(payload[:100])
				_, _ = app.Write(payload[100:])
				_ = app.(*net.TCPConn).CloseWrite()
			}()
			_ = app.SetReadDeadline(time.Now().Add(20 * time.Second))
			got, err := io.ReadAll(app)
			if err != nil || !bytes.Equal(got, payload) {
				t.Errorf("echo: %d of %d bytes, %v", len(got), len(payload), err)
			}
			if !l.conn.ReaderReplaceable() || l.dials.Load() != 1 {
				t.Errorf("not final, or %d dials", l.dials.Load())
			}
		}()
	}
	wg.Wait()
}
