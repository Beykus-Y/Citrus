package adapter

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"

	"github.com/Nemu-x/desync"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeFails connects, and fails the first write (the ClientHello) with err.
type writeFails struct {
	C.ProxyAdapter
	err error
}

type failingWrite struct {
	net.Conn
	err error
}

func (c failingWrite) Write([]byte) (int, error) { return 0, c.err }

func (a writeFails) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	client, server := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, server); _ = server.Close() }()
	return outbound.NewConn(failingWrite{client, a.err}, a), nil
}

// Many desync fakes at once wait for each other. A test that ends there says
// nothing about the proxy, which must not be taken for dead.
func TestURLTestFakeBusyKeepsState(t *testing.T) {
	const url = "https://example.com/"
	busy := fmt.Errorf("%w: no TransmitFile slot within 3s: %w", desync.ErrFakeBusy, os.ErrDeadlineExceeded)
	for _, tc := range []struct {
		name  string
		err   error
		alive bool
	}{
		{"queue", busy, true},
		{"timeout", os.ErrDeadlineExceeded, false},
		{"unsupported", desync.ErrFakeUnsupported, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewProxy(writeFails{outbound.NewDirect(), tc.err})
			_, err := p.URLTest(context.Background(), url, nil)
			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, tc.alive, p.AliveForTestUrl(url))
			if tc.alive {
				assert.Empty(t, p.DelayHistoryForTestUrl(url))
			} else {
				assert.Len(t, p.DelayHistoryForTestUrl(url), 1)
			}
		})
	}
}
