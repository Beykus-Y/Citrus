package tls

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"slices"
	"strings"
	"testing"

	utls "github.com/metacubex/utls"
)

func setFingerprintPolicy(t *testing.T, policy FingerprintPolicy) {
	t.Helper()
	old := GetFingerprintPolicy()
	SetFingerprintPolicy(policy)
	t.Cleanup(func() { SetFingerprintPolicy(old) })
}

func TestParseFingerprintPolicy(t *testing.T) {
	for name, want := range map[string]FingerprintPolicy{
		"": FingerprintPolicyModern, "modern": FingerprintPolicyModern, "Modern": FingerprintPolicyModern,
		"compatibility": FingerprintPolicyCompatibility,
	} {
		if got, err := ParseFingerprintPolicy(name); err != nil || got != want {
			t.Errorf("%q: got %v, %v", name, got, err)
		}
	}
	for _, name := range []string{"legacy", "auto", "chrome", " "} {
		if _, err := ParseFingerprintPolicy(name); err == nil {
			t.Errorf("%q is accepted", name)
		}
	}
	if GetFingerprintPolicy() != FingerprintPolicyModern {
		t.Error("the default policy is not modern")
	}
}

// What every name without a version sends under each policy.
func TestFingerprintPolicyGenericNames(t *testing.T) {
	for name, want := range map[string][2]UClientHelloID{
		"auto":    {utls.HelloChrome_155, utls.HelloChrome_133},
		"chrome":  {utls.HelloChrome_155, utls.HelloChrome_133},
		"firefox": {utls.HelloFirefox_156, utls.HelloFirefox_148},
		"edge":    {utls.HelloEdge_157, utls.HelloEdge_85},
		"ios":     {utls.HelloIOS_26, utls.HelloIOS_14},
		"safari":  {utls.HelloSafari_26_3, utls.HelloSafari_26_3},
		"android": {utls.HelloAndroid_11_OkHttp, utls.HelloAndroid_11_OkHttp},
		"360":     {utls.Hello360_7_5, utls.Hello360_7_5},
		"qq":      {utls.HelloQQ_11_1, utls.HelloQQ_11_1},
	} {
		for policy, id := range want {
			setFingerprintPolicy(t, FingerprintPolicy(policy))
			names := []string{name, strings.ToUpper(name)}
			if _, ok := fingerprints["hello"+name+"_auto"]; ok {
				names = append(names, "hello"+name+"_auto")
			}
			for _, name := range names {
				if got, ok := GetFingerprint(name); !ok || got != id {
					t.Errorf("%v %s: got %v, want %v", FingerprintPolicy(policy), name, got.Str(), id.Str())
				}
			}
		}
	}
}

// Every other name (a pinned version, randomized) is the same under every policy.
func TestFingerprintPolicyKeepsPinnedNames(t *testing.T) {
	generic := []string{"random"}
	for name := range compatibilityFingerprints {
		if _, ok := fingerprints[name]; !ok {
			t.Errorf("%s is not a name of the modern policy", name)
		}
		if strings.ContainsAny(name, "0123456789") {
			t.Errorf("%s has a version, the policy must not change it", name)
		}
		generic = append(generic, name)
	}
	for name := range fingerprints {
		if slices.Contains(generic, name) {
			continue
		}
		setFingerprintPolicy(t, FingerprintPolicyModern)
		modern, _ := GetFingerprint(name)
		setFingerprintPolicy(t, FingerprintPolicyCompatibility)
		if got, ok := GetFingerprint(name); !ok || got != modern {
			t.Errorf("%s: %v under modern, %v under compatibility", name, modern.Str(), got.Str())
		}
	}
	for _, name := range []string{"", "none", "unsafe", "HelloGolang", "nope"} {
		if _, ok := GetFingerprint(name); ok {
			t.Errorf("%q gives a uTLS fingerprint", name)
		}
	}
}

// random keeps its pick for the life of the process; the policy says what that name sends.
func TestFingerprintPolicyRandom(t *testing.T) {
	pick := randomFingerprint()
	if !slices.Contains([]string{"chrome", "safari", "firefox"}, pick) {
		t.Fatalf("random picked %s", pick)
	}
	for _, policy := range []FingerprintPolicy{FingerprintPolicyModern, FingerprintPolicyCompatibility} {
		setFingerprintPolicy(t, policy)
		want, _ := GetFingerprint(pick)
		for range 3 {
			if got, ok := GetFingerprint("random"); !ok || got != want {
				t.Errorf("%v: random is %v, want %v (%s)", policy, got.Str(), want.Str(), pick)
			}
		}
	}
}

// A fingerprint REALITY can't use is replaced by what chrome means under the policy, and both of
// those pass the key share rule of Xray v26.9.8+.
func TestFingerprintPolicyReality(t *testing.T) {
	for policy, chrome := range []UClientHelloID{utls.HelloChrome_155, utls.HelloChrome_133} {
		setFingerprintPolicy(t, FingerprintPolicy(policy))
		for _, name := range []string{"chrome", "auto", "android", "qq", "ios14", "edge85"} {
			fingerprint, ok := GetFingerprint(name)
			if !ok {
				t.Fatalf("no fingerprint %s", name)
			}
			uConn := buildTestRealityHello(t, fingerprint, &RealityConfig{})
			if uConn.ClientHelloID != chrome || !checkRealityKeyShares(uConn.HandshakeState.Hello.KeyShares) {
				t.Errorf("%v %s: REALITY sends %v, want %v", FingerprintPolicy(policy), name, uConn.ClientHelloID.Str(), chrome.Str())
			}
		}
	}
}

func TestEffectiveFingerprints(t *testing.T) {
	setFingerprintPolicy(t, FingerprintPolicyCompatibility)
	list := EffectiveFingerprints()
	if len(list) != len(fingerprints) {
		t.Errorf("%d names, want %d", len(list), len(fingerprints))
	}
	want := map[string]EffectiveFingerprint{
		"chrome":    {"chrome", "Chrome-133", "Chrome-133"},
		"chrome155": {"chrome155", "Chrome-155", "Chrome-155"},
		"firefox":   {"firefox", "Firefox-148", "Firefox-148"},
		"ios":       {"ios", utls.HelloIOS_14.Str(), "Chrome-133"},
		// the label says which hello it is, not the name that was asked for
		"firefox160": {"firefox160", "Firefox-156", "Firefox-156"},
	}
	for _, effective := range list {
		if w, ok := want[effective.Name]; ok && effective != w {
			t.Errorf("got %+v, want %+v", effective, w)
		}
		delete(want, effective.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing %v", want)
	}
}

// clientHelloParts splits a ClientHello handshake message into what comes before the extensions
// (without the random and the session ID, which differ per connection), the extension types in wire
// order and their bodies.
func clientHelloParts(t *testing.T, raw []byte) (head []byte, ids []uint16, bodies map[uint16][]byte) {
	t.Helper()
	p := raw[4:]
	next := func(n int) []byte {
		if len(p) < n {
			t.Fatal("ClientHello is truncated")
		}
		b := p[:n]
		p = p[n:]
		return b
	}
	head = append(head, next(2)...)
	next(32)
	sessionID := next(1)
	head = append(head, sessionID...)
	next(int(sessionID[0]))
	suites := next(2)
	head = append(append(head, suites...), next(int(binary.BigEndian.Uint16(suites)))...)
	compression := next(1)
	head = append(append(head, compression...), next(int(compression[0]))...)
	next(2)
	bodies = map[uint16][]byte{}
	for len(p) > 0 {
		id := binary.BigEndian.Uint16(next(2))
		ids = append(ids, id)
		bodies[id] = next(int(binary.BigEndian.Uint16(next(2))))
	}
	return
}

// firefox160 is the hello Firefox 160 sends, byte for byte except for the keys and random values:
// checked against captures of Firefox 156.0 and 160.0, from Sloth Clash core patch 0046
// (Nemu-x/SlothClash@640eb4d7), which took them from Prizrak-Core v1.19.34-r4.
func TestFirefoxMatchesCaptures(t *testing.T) {
	const (
		extKeyShare = 51
		extECH      = 0xfe0d
	)
	for file, names := range map[string][]string{
		"testdata/firefox156_clienthellos.hex": {"firefox", "firefox156", "hellofirefox_156"},
		"testdata/firefox160_clienthellos.hex": {"firefox", "firefox160", "hellofirefox_160"},
	} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		captures := 0
		for line := range strings.Lines(string(data)) {
			if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
				continue
			}
			capture, err := hex.DecodeString(line)
			if err != nil {
				t.Fatal(err)
			}
			captures++
			wantHead, wantIDs, want := clientHelloParts(t, capture)
			serverName := string(want[0][5:])
			for _, name := range names {
				fingerprint, _ := GetFingerprint(name)
				uConn := UClient(&net.TCPConn{}, &utls.Config{ServerName: serverName}, fingerprint)
				if err := uConn.BuildHandshakeState(); err != nil {
					t.Fatal(err)
				}
				head, ids, got := clientHelloParts(t, uConn.HandshakeState.Hello.Raw)
				if !bytes.Equal(head, wantHead) || !slices.Equal(ids, wantIDs) {
					t.Fatalf("%s: %x %x, Firefox sends %x %x", name, head, ids, wantHead, wantIDs)
				}
				for _, id := range ids {
					g, w := got[id], want[id]
					switch id {
					case extKeyShare: // X25519MLKEM768 (1216), X25519 (32), P-256 (65): lengths and groups, not keys
						if len(g) != len(w) || !bytes.Equal(g[:6], w[:6]) || !bytes.Equal(g[6+1216:6+1216+4], w[6+1216:6+1216+4]) {
							t.Errorf("%s: key shares differ from Firefox's", name)
						}
					case extECH: // GREASE: random AEAD of two, config ID, enc and payload
						if len(g) != len(w) || !bytes.Equal(g[:3], w[:3]) || !bytes.Equal(g[6:8], w[6:8]) {
							t.Errorf("%s: GREASE ECH differs from Firefox's", name)
						}
					default:
						if !bytes.Equal(g, w) {
							t.Errorf("%s: extension %d is %x, Firefox sends %x", name, id, g, w)
						}
					}
				}
			}
		}
		if captures < 2 {
			t.Errorf("%s: only %d captures", file, captures)
		}
	}
}
