package route

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFailedConnectionsAPI(t *testing.T) {
	r := connectionRouter()
	call := func(method, path string) (int, map[string]any) {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
	keys := func(m map[string]any) (out []string) {
		for k := range m {
			out = append(out, k)
		}
		return
	}

	code, _ := call("GET", "/failed")
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = call("DELETE", "/failed")
	assert.Equal(t, http.StatusNoContent, code)

	statistic.SetFailedHistory(10, time.Minute)
	t.Cleanup(func() { statistic.SetFailedHistory(0, 0) })
	for _, host := range []string{"a.example", "b.example"} {
		statistic.Failed().Add(&C.Metadata{Host: host, DstPort: 443}, nil, adapter.NewProxy(outbound.NewDirect()), errors.New("refused"), time.Now())
	}

	code, body := call("GET", "/failed")
	require.Equal(t, http.StatusOK, code)
	assert.EqualValues(t, 2, body["failedTotal"])
	list := body["connections"].([]any)
	require.Len(t, list, 2)
	entry := list[0].(map[string]any)
	assert.ElementsMatch(t, []string{"id", "metadata", "start", "chains", "providerChains", "rule", "rulePayload", "error", "durationMs"}, keys(entry))
	assert.Equal(t, "a.example", entry["metadata"].(map[string]any)["host"])

	_, body = call("GET", "/failed?limit=1")
	assert.Equal(t, "b.example", body["connections"].([]any)[0].(map[string]any)["metadata"].(map[string]any)["host"])
	for _, bad := range []string{"0", "-1", "x"} {
		code, _ = call("GET", "/failed?limit="+bad)
		assert.Equal(t, http.StatusBadRequest, code)
	}

	// the answer of GET /connections stays mihomo's
	_, body = call("GET", "/")
	assert.ElementsMatch(t, []string{"downloadTotal", "uploadTotal", "connections", "memory"}, keys(body))

	code, _ = call("DELETE", "/failed")
	assert.Equal(t, http.StatusNoContent, code)
	_, body = call("GET", "/failed")
	assert.Empty(t, body["connections"])
}
