package executor

import (
	"testing"

	tlsC "github.com/metacubex/mihomo/component/tls"
)

// A reload applies client-fingerprint-policy to proxies that exist already, and
// a reload without the key goes back to the default.
func TestUpdateGeneralClientFingerprintPolicy(t *testing.T) {
	old := GetGeneral()
	t.Cleanup(func() { updateGeneral(old, false) })
	general := *old
	for _, tt := range []struct{ policy, effective, chrome string }{
		{"compatibility", "compatibility", "Chrome-133"},
		{"", "modern", "Chrome-155"},
	} {
		general.ClientFingerprintPolicy = tt.policy
		updateGeneral(&general, false)
		chrome, _ := tlsC.GetFingerprint("chrome")
		if got := GetGeneral().ClientFingerprintPolicy; got != tt.effective || chrome.Str() != tt.chrome {
			t.Errorf("policy %q: GetGeneral says %q, chrome is %s", tt.policy, got, chrome.Str())
		}
	}
}
