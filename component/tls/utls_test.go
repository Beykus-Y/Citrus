package tls

import (
	"net"
	"slices"
	"testing"

	utls "github.com/metacubex/utls"
)

func TestChromeFingerprintIsChrome155(t *testing.T) {
	for name, want := range map[string]UClientHelloID{
		"chrome":           utls.HelloChrome_155,
		"Chrome":           utls.HelloChrome_155,
		"chrome155":        utls.HelloChrome_155,
		"hellochrome_155":  utls.HelloChrome_155,
		"hellochrome_auto": utls.HelloChrome_155,
		"chrome133":        utls.HelloChrome_133,
		"hellochrome_133":  utls.HelloChrome_133,
	} {
		got, ok := GetFingerprint(name)
		if !ok || got != want {
			t.Errorf("%s: got %v (%v), want %v", name, got.Str(), ok, want.Str())
		}
	}
}

// firefox, safari, ios and edge follow the utls Auto parrots; pin what they are so a utls bump that
// moves them shows up here. The hello each of them replaced stays under a pinned name.
func TestBrowserFingerprints(t *testing.T) {
	for name, want := range map[string]UClientHelloID{
		"firefox":           utls.HelloFirefox_156,
		"Firefox":           utls.HelloFirefox_156,
		"hellofirefox_auto": utls.HelloFirefox_156,
		"firefox156":        utls.HelloFirefox_156,
		"firefox160":        utls.HelloFirefox_156,
		"hellofirefox_156":  utls.HelloFirefox_156,
		"hellofirefox_160":  utls.HelloFirefox_156,
		"firefox148":        utls.HelloFirefox_148,
		"hellofirefox_148":  utls.HelloFirefox_148,
		"firefox120":        utls.HelloFirefox_120,
		"safari":            utls.HelloSafari_26_3,
		"hellosafari_auto":  utls.HelloSafari_26_3,
		"hellosafari_26_3":  utls.HelloSafari_26_3,
		"safari16":          utls.HelloSafari_16_0,
		"ios":               utls.HelloIOS_26,
		"helloios_auto":     utls.HelloIOS_26,
		"helloios_26":       utls.HelloIOS_26,
		"ios14":             utls.HelloIOS_14,
		"helloios_14":       utls.HelloIOS_14,
		"edge":              utls.HelloEdge_157,
		"helloedge_auto":    utls.HelloEdge_157,
		"edge157":           utls.HelloEdge_157,
		"helloedge_157":     utls.HelloEdge_157,
		"edge85":            utls.HelloEdge_85,
		"helloedge_85":      utls.HelloEdge_85,
		"helloedge_106":     utls.HelloEdge_85,
	} {
		got, ok := GetFingerprint(name)
		if !ok || got != want {
			t.Errorf("%s: got %v (%v), want %v", name, got.Str(), ok, want.Str())
		}
	}
}

// chromeHello builds the ClientHello of the given fingerprint and returns the extension types
// and the signature schemes it offers.
func chromeHello(t *testing.T, name string) ([]uint16, []utls.SignatureScheme) {
	t.Helper()
	fingerprint, ok := GetFingerprint(name)
	if !ok {
		t.Fatalf("%s: unknown fingerprint", name)
	}
	uConn := UClient(&net.TCPConn{}, &utls.Config{ServerName: "example.com"}, fingerprint)
	if err := uConn.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	raw := uConn.HandshakeState.Hello.Raw
	// handshake header (4), version (2), random (32)
	p := raw[4+2+32:]
	p = p[1+int(p[0]):]                   // session ID
	p = p[2+(int(p[0])<<8|int(p[1])):]    // cipher suites
	p = p[1+int(p[0]):]                   // compression methods
	p = p[2 : 2+(int(p[0])<<8|int(p[1]))] // extensions
	var extensions []uint16
	var schemes []utls.SignatureScheme
	for len(p) > 0 {
		id, length := uint16(p[0])<<8|uint16(p[1]), int(p[2])<<8|int(p[3])
		body := p[4 : 4+length]
		p = p[4+length:]
		extensions = append(extensions, id)
		if id == 13 { // signature_algorithms
			list := body[2:]
			for i := 0; i+1 < len(list); i += 2 {
				schemes = append(schemes, utls.SignatureScheme(uint16(list[i])<<8|uint16(list[i+1])))
			}
		}
	}
	return extensions, schemes
}

func TestChrome155ClientHello(t *testing.T) {
	const trustAnchors = 0xca34
	mldsa := []utls.SignatureScheme{0x0904, 0x0905, 0x0906}

	extensions, schemes := chromeHello(t, "chrome")
	if !slices.Contains(extensions, trustAnchors) {
		t.Errorf("chrome: no trust_anchors extension in %x", extensions)
	}
	if len(schemes) < 4 || !isGREASE(uint16(schemes[0])) || !slices.Equal(schemes[1:4], mldsa) {
		t.Errorf("chrome: signature_algorithms %x does not start with GREASE and ML-DSA-44/65/87", schemes)
	}

	extensions, schemes = chromeHello(t, "chrome133")
	if slices.Contains(extensions, trustAnchors) {
		t.Error("chrome133: unexpected trust_anchors extension")
	}
	for _, scheme := range schemes {
		if slices.Contains(mldsa, scheme) || isGREASE(uint16(scheme)) {
			t.Errorf("chrome133: unexpected signature scheme %x", scheme)
		}
	}
}

// Firefox 156 and later send their extensions in a fixed order, without GREASE; Edge 157 sends
// Chrome 155's hello without trust_anchors; Safari on iOS 26 sends the hello of Safari 26.3.
func TestFirefoxEdgeIOSClientHello(t *testing.T) {
	const trustAnchors = 0xca34
	firefox := []uint16{0, 23, 0xff01, 10, 11, 35, 16, 5, 34, 18, 51, 43, 13, 45, 28, 27, 0xfe0d}
	if extensions, _ := chromeHello(t, "firefox"); !slices.Equal(extensions, firefox) {
		t.Errorf("firefox: extensions %x, want %x", extensions, firefox)
	}

	edge, _ := chromeHello(t, "edge")
	chrome, _ := chromeHello(t, "chrome")
	withoutGREASE := func(extensions []uint16) []uint16 {
		extensions = slices.DeleteFunc(slices.Clone(extensions), func(id uint16) bool { return isGREASE(id) || id == trustAnchors })
		slices.Sort(extensions)
		return extensions
	}
	if slices.Contains(edge, trustAnchors) || !slices.Equal(withoutGREASE(edge), withoutGREASE(chrome)) {
		t.Errorf("edge: extensions %x, want those of chrome %x without trust_anchors", edge, chrome)
	}

	ios, iosSchemes := chromeHello(t, "ios")
	safari, safariSchemes := chromeHello(t, "safari")
	if !slices.Equal(withoutGREASE(ios), withoutGREASE(safari)) || !slices.Equal(iosSchemes, safariSchemes) {
		t.Errorf("ios: extensions %x and schemes %x, want those of safari %x and %x", ios, iosSchemes, safari, safariSchemes)
	}
}
