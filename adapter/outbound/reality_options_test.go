package outbound

import (
	"strings"
	"testing"
)

const testRealityPublicKey = "SuEmqx2lN3HPJCv0YBhmTc-B4MIlGiEfxv-gYTdkbAQ"

func TestRealityOptionsMLKEM(t *testing.T) {
	yes, no := true, false
	for _, tt := range []struct {
		name    string
		option  *bool
		disable bool
	}{{"unset", nil, false}, {"true", &yes, false}, {"false", &no, true}} {
		config, err := RealityOptions{PublicKey: testRealityPublicKey, SupportX25519MLKEM768: tt.option}.Parse()
		if err != nil || config.DisableX25519MLKEM768 != tt.disable || config.MLKEMFingerprint != "" {
			t.Errorf("support-x25519mlkem768 %s: %+v, %v", tt.name, config, err)
		}
	}
	for name, wantErr := range map[string]string{
		"firefox": "", "Safari": "", "random": "", "hellochrome_133": "",
		"ios14": "no X25519MLKEM768", "android": "TLS 1.2", "nope": "invalid", "none": "invalid",
	} {
		config, err := RealityOptions{PublicKey: testRealityPublicKey, MLKEMClientFingerprint: name}.Parse()
		if wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), wantErr) {
				t.Errorf("mlkem-client-fingerprint %s: %v, want %q", name, err, wantErr)
			}
		} else if err != nil || config.MLKEMFingerprint != name {
			t.Errorf("mlkem-client-fingerprint %s: %+v, %v", name, config, err)
		}
	}
}
