//go:build interop

package interop

import (
	"fmt"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The REALITY compatibility matrix: client-fingerprint x support-x25519mlkem768
// x transport, against XRAY_BIN and against Citrus itself. One client process
// has a proxy and a mixed listener for every combination, so a full run takes
// seconds and can be repeated for every Xray release with
//
//	XRAY_BIN=/path/to/xray go test -tags interop -v -run RealityMatrix ./...

// realityMatrixFingerprints are the generic names, their pinned versions and
// the values with a rule of their own. "" is no client-fingerprint at all.
var realityMatrixFingerprints = []string{
	"", "auto", "chrome", "firefox", "safari", "ios", "edge", "random", "randomized",
	"chrome155", "chrome133", "firefox160", "firefox148", "edge157", "edge85", "ios14", "chrome120", "qq", "android",
}

var realityMatrixTransports = []string{"tcp", "xhttp", "grpc"}

// xrayAtLeast compares the version of XRAY_BIN with major.minor.patch.
func xrayAtLeast(t *testing.T, major, minor, patch int) bool {
	t.Helper()
	out, err := exec.Command(xrayBin, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("xray version: %v", err)
	}
	var a, b, c int
	if _, err = fmt.Sscanf(strings.TrimPrefix(string(out), "Xray "), "%d.%d.%d", &a, &b, &c); err != nil {
		t.Fatalf("xray version %q: %v", firstLine(string(out)), err)
	}
	return a*1000000+b*1000+c >= major*1000000+minor*1000+patch
}

// realityMatrixClient starts Citrus with every combination for the servers on
// ports (by transport) and checks each. A server takes the hello with
// X25519MLKEM768 (support-x25519mlkem768 unset or true), the one without it
// (false), or both; what it does not take must be refused.
func realityMatrixClient(t *testing.T, policy string, ports map[string]int, uuid, publicKey string, hybrid, classical bool) {
	type combination struct {
		name    string
		port    int
		blocked bool
	}
	oldServer := xrayBin != "" && !xrayAtLeast(t, 25, 6, 1)
	var combinations []combination
	var proxies, listeners []obj
	for _, transport := range realityMatrixTransports {
		if ports[transport] == 0 {
			continue
		}
		for _, fp := range realityMatrixFingerprints {
			for _, mlkem := range []string{"unset", "true", "false"} {
				if fp == "randomized" && mlkem == "false" && oldServer {
					// these old servers know the first two TLS 1.3 cipher suites
					// only, and randomized may put ChaCha20-Poly1305 first
					continue
				}
				name := fmt.Sprintf("%s/%s/mlkem-%s", transport, fp, mlkem)
				if fp == "" {
					name = fmt.Sprintf("%s/no-fingerprint/mlkem-%s", transport, mlkem)
				}
				realityOpts := obj{"public-key": publicKey, "short-id": shortID}
				if mlkem != "unset" {
					realityOpts["support-x25519mlkem768"] = mlkem == "true"
				}
				proxy := obj{
					"name": name, "type": "vless", "server": "127.0.0.1", "port": ports[transport], "uuid": uuid,
					"network": transport, "tls": true, "servername": realitySNI, "reality-opts": realityOpts,
				}
				if fp != "" {
					proxy["client-fingerprint"] = fp
				}
				switch transport {
				case "tcp":
					proxy["flow"] = "xtls-rprx-vision"
				case "xhttp":
					proxy["alpn"] = []string{"h2"}
					proxy["xhttp-opts"] = obj{"path": "/xh", "mode": "stream-one"}
				case "grpc":
					proxy["grpc-opts"] = obj{"grpc-service-name": "gs"}
				}
				port := freePort(t)
				proxies = append(proxies, proxy)
				listeners = append(listeners, obj{"name": "in-" + name, "type": "mixed", "listen": "127.0.0.1", "port": port, "proxy": name})
				combinations = append(combinations, combination{name, port, mlkem == "false" && !classical || mlkem != "false" && !hybrid})
			}
		}
	}
	cfg := obj{
		"log-level": "debug", "ipv6": false, "proxies": proxies, "listeners": listeners,
		"tcp-connect-timeout": 15000, // all these handshakes at once are slow on a busy machine
		"rules":               []string{"MATCH,REJECT"},
	}
	if policy != "" {
		cfg["client-fingerprint-policy"] = policy
	}
	startCitrus(t, "citrus-client", cfg, combinations[len(combinations)-1].port)
	t.Run("all", func(t *testing.T) {
		for _, c := range combinations {
			if c.blocked {
				continue
			}
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				checkTraffic(t, c.port)
			})
		}
	})
	// A refused request only waits between Citrus's retries until its own
	// timeout, so all of them wait together, however few tests run at once. They
	// come last: their retries would slow down the handshakes above.
	type refused struct {
		name string
		body string
	}
	results := make(chan refused)
	waiting := 0
	for _, c := range combinations {
		if !c.blocked {
			continue
		}
		waiting++
		go func() {
			var body []byte
			tok := token()
			if resp, err := socksClient(c.port, 8*time.Second).Get("http://" + echoAddr + "/ping?t=" + tok); err == nil {
				body, _ = io.ReadAll(resp.Body)
				resp.Body.Close()
			}
			if !strings.Contains(string(body), tok) {
				body = nil
			}
			results <- refused{c.name, string(body)}
		}()
	}
	for range waiting {
		if r := <-results; r.body != "" {
			t.Errorf("%s: traffic went through, expected a rejection", r.name)
		}
	}
	t.Logf("%d combinations, %d of them refused", len(combinations), waiting)
}

func TestCitrusClientXrayServerRealityMatrix(t *testing.T) {
	needXray(t)
	keys, id := genX25519Go(t), genUUIDGo(t)
	ports := map[string]int{}
	var inbounds []obj
	for _, transport := range realityMatrixTransports {
		if transport == "xhttp" && !xrayAtLeast(t, 25, 1, 1) {
			continue // the first XHTTP releases look for the padding elsewhere
		}
		ports[transport] = freePort(t)
		user := obj{"id": id}
		stream := obj{"network": transport, "security": "reality", "realitySettings": obj{
			"dest": targetAddr, "serverNames": []string{realitySNI},
			"privateKey": keys.priv, "shortIds": []string{shortID},
		}}
		switch transport {
		case "tcp":
			user["flow"] = "xtls-rprx-vision"
		case "xhttp":
			stream["xhttpSettings"] = obj{"path": "/xh", "mode": "auto"}
		case "grpc":
			stream["grpcSettings"] = obj{"serviceName": "gs"}
		}
		inbounds = append(inbounds, obj{
			"listen": "127.0.0.1", "port": ports[transport], "protocol": "vless",
			"settings": obj{"clients": []obj{user}, "decryption": "none"}, "streamSettings": stream,
		})
	}
	startXray(t, "xray-server", obj{"log": xrayLog(), "inbounds": inbounds, "outbounds": []obj{xrayFreedom()}}, ports["grpc"])

	hybrid, classical := xrayAtLeast(t, 25, 5, 16), !xrayAtLeast(t, 26, 9, 8)
	for _, policy := range []string{"modern", "compatibility"} {
		t.Run(policy, func(t *testing.T) { realityMatrixClient(t, policy, ports, id, keys.pub, hybrid, classical) })
	}
}

// The same matrix with Citrus as the server; it needs no foreign binary, but
// the package runs only with one of them set.
func TestCitrusClientCitrusServerRealityMatrix(t *testing.T) {
	if citrusBin == "" {
		t.Skip("no foreign binary is set, see TestMain")
	}
	for _, needMLKEM := range []bool{false, true} {
		t.Run(fmt.Sprintf("require-mlkem-%v", needMLKEM), func(t *testing.T) {
			keys, id := genX25519Go(t), genUUIDGo(t)
			ports := map[string]int{}
			var listeners []obj
			for _, transport := range realityMatrixTransports {
				ports[transport] = freePort(t)
				user := obj{"username": "u", "uuid": id}
				listener := obj{
					"name": transport, "type": "vless", "listen": "127.0.0.1", "port": ports[transport], "users": []obj{user},
					"reality-config": obj{
						"dest": targetAddr, "private-key": keys.priv, "short-id": []string{shortID},
						"server-names": []string{realitySNI}, "require-x25519mlkem768": needMLKEM,
					},
				}
				switch transport {
				case "tcp":
					user["flow"] = "xtls-rprx-vision"
				case "xhttp":
					listener["xhttp-config"] = obj{"path": "/xh", "mode": "auto"}
				case "grpc":
					listener["grpc-service-name"] = "gs"
				}
				listeners = append(listeners, listener)
			}
			cfg := citrusServer(nil)
			cfg["listeners"] = listeners
			startCitrus(t, "citrus-server", cfg, ports["grpc"])
			realityMatrixClient(t, "", ports, id, keys.pub, true, !needMLKEM)
		})
	}
}

// Xray clients of XRAY_BIN's release against a Citrus server, over every
// transport. Xray's randomized is left out: some of its hellos name a curve
// Xray itself cannot make a key for. A gRPC client before v26 may lose a short
// answer (EOF): the Citrus server ends a stream without the gRPC trailers.
func TestXrayClientCitrusServerRealityMatrix(t *testing.T) {
	needXray(t)
	keys, id := genX25519Go(t), genUUIDGo(t)
	type combination struct {
		name string
		port int
	}
	var combinations []combination
	var listeners, inbounds, outbounds, rules []obj
	for _, transport := range realityMatrixTransports {
		if transport == "xhttp" && !xrayAtLeast(t, 25, 1, 1) {
			continue
		}
		sport := freePort(t)
		user := obj{"username": "u", "uuid": id}
		listener := obj{
			"name": transport, "type": "vless", "listen": "127.0.0.1", "port": sport, "users": []obj{user},
			"reality-config": obj{
				"dest": targetAddr, "private-key": keys.priv, "short-id": []string{shortID}, "server-names": []string{realitySNI},
			},
		}
		xrayUser := obj{"id": id, "encryption": "none"}
		stream := obj{"network": transport, "security": "reality"}
		switch transport {
		case "tcp":
			user["flow"], xrayUser["flow"] = "xtls-rprx-vision", "xtls-rprx-vision"
		case "xhttp":
			listener["xhttp-config"] = obj{"path": "/xh", "mode": "auto"}
			stream["xhttpSettings"] = obj{"path": "/xh", "mode": "stream-one"}
		case "grpc":
			listener["grpc-service-name"] = "gs"
			stream["grpcSettings"] = obj{"serviceName": "gs"}
		}
		listeners = append(listeners, listener)
		settings := obj{"vnext": []obj{{"address": "127.0.0.1", "port": sport, "users": []obj{xrayUser}}}}
		if xrayAtLeast(t, 26, 9, 8) { // v26.12.22 no longer reads vnext
			settings = merge(xrayUser, obj{"address": "127.0.0.1", "port": sport})
		}
		for _, fp := range []string{"chrome", "firefox", "safari", "ios", "edge"} {
			name, port := transport+"/"+fp, freePort(t)
			in := xraySocksIn(port)
			in["tag"] = "in-" + name
			inbounds = append(inbounds, in)
			outbounds = append(outbounds, obj{
				"tag": name, "protocol": "vless",
				"settings": settings,
				"streamSettings": merge(stream, obj{"realitySettings": obj{
					"fingerprint": fp, "serverName": realitySNI, "publicKey": keys.pub, "shortId": shortID,
				}}),
			})
			rules = append(rules, obj{"type": "field", "inboundTag": []string{"in-" + name}, "outboundTag": name})
			combinations = append(combinations, combination{name, port})
		}
	}
	server := citrusServer(nil)
	server["listeners"] = listeners
	startCitrus(t, "citrus-server", server, listeners[len(listeners)-1]["port"].(int))
	last := combinations[len(combinations)-1].port
	startXray(t, "xray-client", obj{"log": xrayLog(), "inbounds": inbounds, "outbounds": outbounds, "routing": obj{"rules": rules}}, last)
	time.Sleep(200 * time.Millisecond)
	t.Run("all", func(t *testing.T) {
		for _, c := range combinations {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				checkTraffic(t, c.port)
			})
		}
	})
}
