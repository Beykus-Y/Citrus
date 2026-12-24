package main

import (
	"archive/zip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssetPlatform(t *testing.T) {
	const version = "v1.0.0-beta.2"
	// Asset names as build.yml produces them: citrus-<goos>-<output>-<version>.
	for name, want := range map[string][2]string{
		"citrus-linux-386-" + version + ".gz":              {"linux", "386"},
		"citrus-linux-386-softfloat-" + version + ".gz":    {"linux", "386"},
		"citrus-linux-amd64-v3-" + version + ".gz":         {"linux", "amd64"},
		"citrus-linux-amd64-compatible-" + version + ".gz": {"linux", "amd64"},
		"citrus-linux-arm64-" + version + ".gz":            {"linux", "arm64"},
		"citrus-linux-armv5-" + version + ".gz":            {"linux", "arm"},
		"citrus-linux-armv6-" + version + ".gz":            {"linux", "arm"},
		"citrus-linux-armv7-" + version + ".gz":            {"linux", "arm"},
		"citrus-linux-mips-hardfloat-" + version + ".gz":   {"linux", "mips"},
		"citrus-linux-mipsle-softfloat-" + version + ".gz": {"linux", "mipsle"},
		"citrus-linux-mips64le-" + version + ".gz":         {"linux", "mips64le"},
		"citrus-linux-loong64-abi1-" + version + ".gz":     {"linux", "loong64"},
		"citrus-linux-loong64-abi2-" + version + ".gz":     {"linux", "loong64"},
		"citrus-linux-riscv64-" + version + ".gz":          {"linux", "riscv64"},
		"citrus-darwin-arm64-" + version + ".gz":           {"darwin", "arm64"},
		"citrus-windows-amd64-v3-" + version + ".zip":      {"windows", "amd64"},
		"citrus-windows-arm64-" + version + ".zip":         {"windows", "arm64"},
		"citrus-freebsd-amd64-v1-" + version + ".gz":       {"freebsd", "amd64"},
		"citrus-android-armv7-" + version + ".gz":          {"android", "arm"},
		"citrus-android-arm64-v8-" + version + ".gz":       {"android", "arm64"},
	} {
		goos, goarch, ok := assetPlatform(name, version)
		if !ok || goos != want[0] || goarch != want[1] {
			t.Errorf("%s: got %s/%s ok=%v, want %s/%s", name, goos, goarch, ok, want[0], want[1])
		}
	}
	if _, _, ok := assetPlatform("citrus-"+version+".gz", version); ok {
		t.Error("a name without a platform was accepted")
	}
}

// Exercise the same staging script and signer used by Upload-Release, with
// throwaway signing keys. No GitHub writes or production credentials.
func TestSignedSDKRelease(t *testing.T) {
	const version = "v1.0.0-beta.2"
	const commit = "0123456789abcdef0123456789abcdef01234567"
	work := t.TempDir()
	input := filepath.Join(work, "sdk-bundles")
	output := filepath.Join(work, "bin")
	if err := os.Mkdir(output, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	type bundle struct{ artifact, payload, goos, goarch string }
	bundles := []bundle{
		{"Android", "Citrus.aar", "android", "universal"},
		{"iOS", "Citrus.xcframework.zip", "ios", "universal"},
		{"linux-amd64", "libcitrus.so", "linux", "amd64"},
		{"linux-arm64", "libcitrus.so", "linux", "arm64"},
		{"darwin-amd64", "libcitrus.dylib", "darwin", "amd64"},
		{"darwin-arm64", "libcitrus.dylib", "darwin", "arm64"},
		{"windows-amd64", "citrus.dll", "windows", "amd64"},
		{"windows-arm64", "citrus.dll", "windows", "arm64"},
		{"source", "Citrus-source.tar.gz", "source", "universal"},
	}
	want := make(map[string]bundle, len(bundles))
	for _, b := range bundles {
		dir := filepath.Join(input, "Citrus-SDK-"+b.artifact)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		files := map[string]string{b.payload: b.artifact, "VERSION": version + "\n", "SOURCE-COMMIT": commit + "\n"}
		if b.goos == "linux" || b.goos == "darwin" {
			files["smoke"] = "ABI smoke fixture"
		}
		var checksums strings.Builder
		for relative, body := range files {
			write(filepath.Join(dir, relative), body)
			fmt.Fprintf(&checksums, "%x  %s\n", sha256.Sum256([]byte(body)), relative)
		}
		write(filepath.Join(dir, "SHA256SUMS"), checksums.String())
		want["citrus-sdk-"+strings.ToLower(b.artifact)+"-"+version+".zip"] = b
	}

	stage := func() ([]byte, error) {
		return exec.Command("bash", "../../../scripts/sdk/stage-release.sh", input, output, version, commit).CombinedOutput()
	}
	// The source bundle is last in the matrix. Failure there must not leave
	// staged archives for the other eight bundles behind.
	sourceVersion := filepath.Join(input, "Citrus-SDK-source", "VERSION")
	write(sourceVersion, "v9.9.9\n")
	if log, err := stage(); err == nil {
		t.Fatalf("accepted stale source bundle: %s", log)
	}
	if files, err := os.ReadDir(output); err != nil || len(files) != 0 {
		t.Fatalf("failed staging left files: %v (%v)", files, err)
	}
	write(sourceVersion, version+"\n")
	if log, err := stage(); err != nil {
		t.Fatalf("stage SDK release: %v\n%s", err, log)
	}

	const coreName = "citrus-linux-amd64-" + version + ".gz"
	write(filepath.Join(output, coreName), "core fixture")
	publicKeys := make(map[string]ed25519.PublicKey, 2)
	for _, id := range []string{"primary", "recovery"} {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		publicKeys["2026-"+id] = pub
		t.Setenv("CITRUS_UPDATE_"+strings.ToUpper(id)+"_PRIVATE_KEY", base64.StdEncoding.EncodeToString(priv))
	}
	signer := exec.Command("go", "run", "-mod=readonly", ".", "-dir", output,
		"-channel", "release", "-version", version, "-commit", commit, "-sequence", "1")
	if log, err := signer.CombinedOutput(); err != nil {
		t.Fatalf("generate manifest: %v\n%s", err, log)
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(output, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	manifestBytes := read("update-manifest.json")
	var sigs envelope
	if err := json.Unmarshal(read("update-manifest.sig.json"), &sigs); err != nil {
		t.Fatal(err)
	}
	if sigs.Schema != 1 || len(sigs.Signatures) != len(publicKeys) {
		t.Fatalf("unexpected signature envelope: %#v", sigs)
	}
	for _, sig := range sigs.Signatures {
		decoded, err := base64.StdEncoding.DecodeString(sig.Signature)
		key, known := publicKeys[sig.KeyID]
		if err != nil || !known || !ed25519.Verify(key, append([]byte(domain), manifestBytes...), decoded) {
			t.Fatalf("invalid signature for %s", sig.KeyID)
		}
		delete(publicKeys, sig.KeyID)
	}
	var m manifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		t.Fatal(err)
	}
	if m.Version != version || m.Commit != commit || len(m.Artifacts) != len(bundles)+1 {
		t.Fatalf("unexpected manifest: %#v", m)
	}
	sawCore := false
	for _, a := range m.Artifacts {
		data := read(a.Name)
		if a.Size != int64(len(data)) || a.SHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
			t.Errorf("manifest does not match release file %s", a.Name)
		}
		if a.Name == coreName {
			sawCore = a.GOOS == "linux" && a.GOARCH == "amd64"
			continue
		}
		b, ok := want[a.Name]
		if !ok || a.GOOS != b.goos || a.GOARCH != b.goarch {
			t.Errorf("wrong SDK asset platform: %#v", a)
			continue
		}
		delete(want, a.Name)
		z, err := zip.OpenReader(filepath.Join(output, a.Name))
		if err != nil {
			t.Fatal(err)
		}
		containsPayload := false
		for _, f := range z.File {
			containsPayload = containsPayload || f.Name == b.payload
			if f.Name == "smoke" && f.Mode().Perm()&0o111 == 0 {
				t.Errorf("archive lost executable bit: %s", a.Name)
			}
		}
		z.Close()
		if !containsPayload {
			t.Errorf("missing %s from %s", b.payload, a.Name)
		}
	}
	if !sawCore || len(want) != 0 {
		t.Fatalf("incomplete signed release: core=%v SDK missing=%v", sawCore, want)
	}
}
