package route

import (
	"strings"
	"testing"

	"github.com/metacubex/chi"
	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/stretchr/testify/require"
)

func TestPatchTunUDPSessionLimit(t *testing.T) {
	router := chi.NewRouter()
	router.Patch("/configs", patchConfigs)
	patch := func(body string) int {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPatch, "/configs", strings.NewReader(body)))
		return w.Code
	}
	t.Cleanup(func() { patch(`{"tun":{"enable":false,"udp-session-limit":0}}`) })

	require.Equal(t, http.StatusNoContent, patch(`{"tun":{"enable":false,"udp-session-limit":200}}`))
	require.Equal(t, 200, tunnel.TUNUDPSessionLimit())
	require.Equal(t, 200, executor.GetGeneral().Tun.UDPSessionLimit)

	require.Equal(t, http.StatusBadRequest, patch(`{"tun":{"enable":false,"udp-session-limit":-1}}`))
	require.Equal(t, http.StatusNoContent, patch(`{"tun":{"enable":false}}`), "a patch without the key keeps the limit")
	require.Equal(t, 200, tunnel.TUNUDPSessionLimit())

	require.Equal(t, http.StatusNoContent, patch(`{"tun":{"enable":false,"udp-session-limit":0}}`))
	require.Equal(t, tunnel.DefaultTUNUDPSessionLimit, tunnel.TUNUDPSessionLimit())
}
