package route

import (
	"encoding/json"
	"testing"

	tlsC "github.com/metacubex/mihomo/component/tls"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

func TestGetClientFingerprints(t *testing.T) {
	old := tlsC.GetFingerprintPolicy()
	t.Cleanup(func() { tlsC.SetFingerprintPolicy(old) })
	for policy, chrome := range map[string]string{"modern": "Chrome-155", "compatibility": "Chrome-133"} {
		parsed, err := tlsC.ParseFingerprintPolicy(policy)
		if err != nil {
			t.Fatal(err)
		}
		tlsC.SetFingerprintPolicy(parsed)
		w := httptest.NewRecorder()
		configRouter().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/client-fingerprints", nil))
		var body struct {
			Policy       string                      `json:"policy"`
			Fingerprints []tlsC.EffectiveFingerprint `json:"fingerprints"`
		}
		if err = json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK || body.Policy != policy {
			t.Fatalf("status %d, %v: %s", w.Code, err, w.Body)
		}
		seen := map[string]string{}
		for _, fingerprint := range body.Fingerprints {
			seen[fingerprint.Name] = fingerprint.TLS + " " + fingerprint.REALITY
		}
		if seen["chrome"] != chrome+" "+chrome || seen["chrome133"] != "Chrome-133 Chrome-133" {
			t.Errorf("%s: chrome %q, chrome133 %q", policy, seen["chrome"], seen["chrome133"])
		}
	}
}
