package adapter

import (
	"context"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hangs connects never.
type hangs struct{ C.ProxyAdapter }

func (a hangs) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// A test that its caller gave up (a client closed the request of the API) says
// nothing about the proxy. One that ran out of time does.
func TestURLTestCanceledKeepsState(t *testing.T) {
	const url = "https://example.com/"
	for _, canceled := range []bool{true, false} {
		p := NewProxy(hangs{outbound.NewDirect()})
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		if canceled {
			time.AfterFunc(20*time.Millisecond, cancel)
		}
		_, err := p.URLTest(ctx, url, nil)
		cancel()
		require.Error(t, err)
		assert.Equal(t, canceled, p.AliveForTestUrl(url), "canceled=%v", canceled)
	}
}
