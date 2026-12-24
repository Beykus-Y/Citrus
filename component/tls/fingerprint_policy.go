package tls

import (
	"fmt"
	"sort"
	"strings"
	"sync/atomic"

	utls "github.com/metacubex/utls"
)

// FingerprintPolicy says what the client-fingerprint names without a version
// (chrome, firefox, edge, ios and their hello*_auto forms) mean. A name with a
// version (chrome155, firefox148, hellochrome_133) is the same under every
// policy, and so are safari, android, 360, qq and randomized. random picks one
// of chrome, safari and firefox, and the policy says what that name means.
type FingerprintPolicy int32

const (
	// FingerprintPolicyModern is the default: the names follow the browsers.
	FingerprintPolicyModern FingerprintPolicy = iota
	// FingerprintPolicyCompatibility gives the names the hellos they have in
	// mihomo v1.19.34: Chrome 133, Firefox 148, Edge 85 and iOS 14.
	FingerprintPolicyCompatibility
)

func (p FingerprintPolicy) String() string {
	if p == FingerprintPolicyCompatibility {
		return "compatibility"
	}
	return "modern"
}

// ParseFingerprintPolicy parses client-fingerprint-policy; empty is the default.
func ParseFingerprintPolicy(policy string) (FingerprintPolicy, error) {
	switch strings.ToLower(policy) {
	case "", "modern":
		return FingerprintPolicyModern, nil
	case "compatibility":
		return FingerprintPolicyCompatibility, nil
	}
	return 0, fmt.Errorf("invalid client-fingerprint-policy %q, must be modern or compatibility", policy)
}

var fingerprintPolicy atomic.Int32

// SetFingerprintPolicy applies to the handshakes that start after it.
func SetFingerprintPolicy(policy FingerprintPolicy) { fingerprintPolicy.Store(int32(policy)) }

func GetFingerprintPolicy() FingerprintPolicy { return FingerprintPolicy(fingerprintPolicy.Load()) }

// compatibilityFingerprints are the names FingerprintPolicyCompatibility changes.
var compatibilityFingerprints = map[string]UClientHelloID{
	"auto":              utls.HelloChrome_133,
	"chrome":            utls.HelloChrome_133,
	"hellochrome_auto":  utls.HelloChrome_133,
	"firefox":           utls.HelloFirefox_148,
	"hellofirefox_auto": utls.HelloFirefox_148,
	"edge":              utls.HelloEdge_85,
	"helloedge_auto":    utls.HelloEdge_85,
	"ios":               utls.HelloIOS_14,
	"helloios_auto":     utls.HelloIOS_14,
}

// lookupFingerprint resolves a lower-case name under the current policy.
func lookupFingerprint(name string) (UClientHelloID, bool) {
	if GetFingerprintPolicy() == FingerprintPolicyCompatibility {
		if fingerprint, ok := compatibilityFingerprints[name]; ok {
			return fingerprint, true
		}
	}
	fingerprint, ok := fingerprints[name]
	return fingerprint, ok
}

// EffectiveFingerprint is what a client-fingerprint name sends right now.
type EffectiveFingerprint struct {
	Name string `json:"name"`
	// TLS is the hello of plain TLS, REALITY the one a REALITY proxy sends with
	// X25519MLKEM768 on (the default), such as "Chrome-155".
	TLS     string `json:"tls"`
	REALITY string `json:"reality"`
}

// EffectiveFingerprints lists every client-fingerprint name, sorted.
func EffectiveFingerprints() []EffectiveFingerprint {
	list := make([]EffectiveFingerprint, 0, len(fingerprints))
	for name := range fingerprints {
		fingerprint, ok := resolveFingerprint(name)
		if !ok {
			continue
		}
		reality, _ := chooseRealityFingerprint(fingerprint, true)
		list = append(list, EffectiveFingerprint{Name: name, TLS: fingerprint.Str(), REALITY: reality.Str()})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list
}
