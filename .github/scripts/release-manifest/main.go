package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const domain = "CITRUS-UPDATE-MANIFEST-V1\n"

type artifact struct {
	Name   string `json:"name"`
	GOOS   string `json:"goos"`
	GOARCH string `json:"goarch"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type manifest struct {
	Schema    int        `json:"schema"`
	Channel   string     `json:"channel"`
	Sequence  uint64     `json:"sequence"`
	Version   string     `json:"version"`
	Commit    string     `json:"commit"`
	IssuedAt  time.Time  `json:"issued_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	Artifacts []artifact `json:"artifacts"`
}
type signature struct {
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}
type envelope struct {
	Schema     int         `json:"schema"`
	Signatures []signature `json:"signatures"`
}

func main() {
	dir := flag.String("dir", "bin", "artifact directory")
	channel := flag.String("channel", "", "release channel")
	version := flag.String("version", "", "release version")
	commit := flag.String("commit", "", "source commit")
	sequenceText := flag.String("sequence", "", "monotonic build sequence")
	expires := flag.Duration("expires", 30*24*time.Hour, "manifest validity")
	flag.Parse()
	sequence, err := strconv.ParseUint(*sequenceText, 10, 64)
	if err != nil || sequence == 0 || *channel == "" || *version == "" || *commit == "" {
		fatal("invalid channel/version/commit/sequence")
	}
	entries, err := os.ReadDir(*dir)
	if err != nil {
		fatal(err.Error())
	}
	var artifacts []artifact
	coreArtifacts := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || (!strings.HasSuffix(name, ".gz") && !strings.HasSuffix(name, ".zip")) || !strings.HasPrefix(name, "citrus-") || !strings.Contains(name, "-"+*version) {
			continue
		}
		goos, goarch, ok := assetPlatform(name, *version)
		if !ok {
			fatal("cannot identify platform for " + name)
		}
		file, err := os.Open(filepath.Join(*dir, name))
		if err != nil {
			fatal(err.Error())
		}
		hash := sha256.New()
		size, err := io.Copy(hash, file)
		file.Close()
		if err != nil {
			fatal(err.Error())
		}
		artifacts = append(artifacts, artifact{Name: name, GOOS: goos, GOARCH: goarch, Size: size, SHA256: hex.EncodeToString(hash.Sum(nil))})
		if !strings.HasPrefix(name, "citrus-sdk-") {
			coreArtifacts++
		}
	}
	if coreArtifacts == 0 {
		fatal("no core update artifacts")
	}
	sort.Slice(artifacts, func(i, j int) bool { return artifacts[i].Name < artifacts[j].Name })
	now := time.Now().UTC().Truncate(time.Second)
	m := manifest{Schema: 1, Channel: *channel, Sequence: sequence, Version: *version, Commit: *commit, IssuedAt: now, ExpiresAt: now.Add(*expires), Artifacts: artifacts}
	manifestBytes, err := json.Marshal(m)
	if err != nil {
		fatal(err.Error())
	}
	message := append([]byte(domain), manifestBytes...)
	var signatures []signature
	for _, key := range []struct{ id, env string }{{"2026-primary", "CITRUS_UPDATE_PRIMARY_PRIVATE_KEY"}, {"2026-recovery", "CITRUS_UPDATE_RECOVERY_PRIVATE_KEY"}} {
		encoded := os.Getenv(key.env)
		privateKey, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(privateKey) != ed25519.PrivateKeySize {
			fatal(key.env + " is missing or invalid")
		}
		sig := ed25519.Sign(ed25519.PrivateKey(privateKey), message)
		signatures = append(signatures, signature{KeyID: key.id, Signature: base64.StdEncoding.EncodeToString(sig)})
	}
	envelopeBytes, _ := json.Marshal(envelope{Schema: 1, Signatures: signatures})
	if err := os.WriteFile(filepath.Join(*dir, "update-manifest.json"), manifestBytes, 0o644); err != nil {
		fatal(err.Error())
	}
	if err := os.WriteFile(filepath.Join(*dir, "update-manifest.sig.json"), envelopeBytes, 0o644); err != nil {
		fatal(err.Error())
	}
}

// assetPlatform returns GOOS and GOARCH for SDK bundles and core assets named
// citrus-<goos>-<output>-<version>.<ext>, where output is the build matrix's
// name for the variant (amd64-v3, armv7, loong64-abi2, arm64-v8, ...). The
// updater compares GOARCH with runtime.GOARCH, so it must be the bare value.
func assetPlatform(name, version string) (goos, goarch string, ok bool) {
	// SDK bundles are additional signed assets, not core updater candidates.
	if sdk, isSDK := strings.CutPrefix(name, "citrus-sdk-"); isSDK {
		target, versionMatches := strings.CutSuffix(sdk, "-"+version+".zip")
		if !versionMatches {
			return "", "", false
		}
		switch target {
		case "android", "ios", "source":
			return target, "universal", true
		case "linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64", "windows-amd64", "windows-arm64":
			goos, goarch, _ = strings.Cut(target, "-")
			return goos, goarch, true
		default:
			return "", "", false
		}
	}
	base := strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), ".zip")
	base = strings.TrimSuffix(base, "-"+version)
	parts := strings.Split(base, "-")
	if len(parts) < 3 || parts[0] != "citrus" {
		return "", "", false
	}
	goarch = parts[2]
	if strings.HasPrefix(goarch, "armv") {
		goarch = "arm" // armv5, armv6, armv7: GOARM is in the name only
	}
	return parts[1], goarch, true
}

func fatal(message string) { fmt.Fprintln(os.Stderr, message); os.Exit(1) }
