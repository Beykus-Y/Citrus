package resource

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/log"

	mHttp "github.com/metacubex/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type source struct {
	*httptest.Server
	hits atomic.Int64
	last atomic.Value // http.Header
}

func newSource(t *testing.T, h http.HandlerFunc) *source {
	t.Helper()
	s := &source{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		s.last.Store(r.Header.Clone())
		h(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func serve(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
}

// parseOK accepts documents that start with "ok".
func parseOK(buf []byte) (string, error) {
	if !bytes.HasPrefix(buf, []byte("ok")) {
		return "", errors.New("does not parse")
	}
	return string(buf), nil
}

func newFallbackFetcher(t *testing.T, timeout time.Duration, sizeLimit int64, header map[string][]string, urls ...string) (*Fetcher[string], *HTTPVehicle) {
	t.Helper()
	v := NewHTTPVehicle(urls[0], filepath.Join(t.TempDir(), "p"), "", header, timeout, sizeLimit)
	v.SetFallbackURLs("test", urls[1:])
	f := NewFetcher("test", 0, v, nil, parseOK, nil)
	t.Cleanup(func() { _ = f.Close() })
	return f, v
}

func TestFallbackMovesOn(t *testing.T) {
	closed := httptest.NewServer(nil)
	closed.Close()
	truncated := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("ok"))
	}
	for name, url := range map[string]string{
		"refused":       closed.URL,
		"status":        newSource(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) }).URL,
		"stray 304":     newSource(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(304) }).URL,
		"not parsing":   newSource(t, serve("garbage")).URL,
		"over limit":    newSource(t, serve("ok"+strings.Repeat("x", 100))).URL,
		"truncated":     newSource(t, truncated).URL,
		"html":          newSource(t, serve("\n<!DOCTYPE html><html>blocked</html>")).URL,
		"redirect loop": newSource(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/again", 302) }).URL,
	} {
		t.Run(name, func(t *testing.T) {
			backup, unused := newSource(t, serve("ok backup")), newSource(t, serve("ok unused"))
			f, v := newFallbackFetcher(t, 5*time.Second, 64, nil, url, backup.URL, unused.URL)
			got, same, err := f.Update()
			require.NoError(t, err)
			assert.False(t, same)
			assert.Equal(t, "ok backup", got)
			assert.Zero(t, unused.hits.Load())
			saved, err := os.ReadFile(v.Path())
			require.NoError(t, err)
			assert.Equal(t, "ok backup", string(saved))
			assert.Zero(t, f.backoff.Attempt())
		})
	}
}

// The main address is tried first on every update.
func TestFallbackReturnsToMain(t *testing.T) {
	var up atomic.Bool
	main := newSource(t, func(w http.ResponseWriter, _ *http.Request) {
		if !up.Load() {
			w.WriteHeader(503)
			return
		}
		_, _ = w.Write([]byte("ok main"))
	})
	backup := newSource(t, serve("ok backup"))
	f, _ := newFallbackFetcher(t, 5*time.Second, 0, nil, main.URL, backup.URL)
	got, _, err := f.Update()
	require.NoError(t, err)
	assert.Equal(t, "ok backup", got)
	up.Store(true)
	got, _, err = f.Update()
	require.NoError(t, err)
	assert.Equal(t, "ok main", got)
	assert.EqualValues(t, 1, backup.hits.Load())
}

// When nothing works the saved file and the loaded document stay, one failed
// attempt is counted, and neither the error nor the log shows the secrets.
func TestFallbackAllFail(t *testing.T) {
	good := atomic.Bool{}
	good.Store(true)
	main := newSource(t, func(w http.ResponseWriter, _ *http.Request) {
		if good.Load() {
			_, _ = w.Write([]byte("ok first"))
			return
		}
		panic(http.ErrAbortHandler)
	})
	backup := newSource(t, serve("garbage"))
	f, v := newFallbackFetcher(t, 5*time.Second, 0, map[string][]string{"X-Key": {"secret-header"}},
		main.URL+"/secret-path?token=secret-query", strings.Replace(backup.URL, "://", "://user:secret-pass@", 1)+"/secret-path2")
	_, _, err := f.Update()
	require.NoError(t, err)

	good.Store(false)
	sub := log.Subscribe()
	defer log.UnSubscribe(sub)
	_, _, err = f.Update()
	require.Error(t, err)
	assert.EqualValues(t, 1, f.backoff.Attempt())
	assert.NotContains(t, err.Error(), "secret")
	assert.Contains(t, err.Error(), main.URL)
	assert.Contains(t, err.Error(), backup.URL)
	select {
	case event := <-sub:
		assert.Contains(t, event.Payload, "trying "+backup.URL)
		assert.NotContains(t, event.Payload, "secret")
	case <-time.After(5 * time.Second):
		t.Error("no log line")
	}
	saved, err := os.ReadFile(v.Path())
	require.NoError(t, err)
	assert.Equal(t, "ok first", string(saved))
}

// Addresses that hang share a bounded time, and the last one still gets its
// turn.
func TestFallbackTimeBound(t *testing.T) {
	hang := newSource(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	backup := newSource(t, serve("ok backup"))
	const timeout = 500 * time.Millisecond
	urls := []string{hang.URL}
	for i := 0; i < MaxFallbackURLs-1; i++ {
		urls = append(urls, hang.URL+"/"+strings.Repeat("x", i+1))
	}
	f, _ := newFallbackFetcher(t, timeout, 0, nil, append(urls, backup.URL)...)
	start := time.Now()
	got, _, err := f.Update()
	require.NoError(t, err)
	assert.Equal(t, "ok backup", got)
	assert.Less(t, time.Since(start), fallbackBudget*timeout+timeout)
}

func TestFallbackStopsOnClose(t *testing.T) {
	entered := make(chan struct{}, 1)
	hang := newSource(t, func(_ http.ResponseWriter, r *http.Request) { entered <- struct{}{}; <-r.Context().Done() })
	backup := newSource(t, serve("ok backup"))
	f, _ := newFallbackFetcher(t, 30*time.Second, 0, nil, hang.URL, backup.URL)
	go func() { <-entered; _ = f.Close() }()
	_, _, err := f.Update()
	assert.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, backup.hits.Load())
}

// Credentials configured for the main address are not sent to another host.
func TestFallbackHeaders(t *testing.T) {
	bad := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }
	main, other := newSource(t, bad), newSource(t, serve("ok"))
	header := map[string][]string{"authorization": {"Bearer t"}, "Cookie": {"c=1"}, "User-Agent": {"ua"}, "X-Hwid": {"id"}}
	f, _ := newFallbackFetcher(t, 5*time.Second, 0, header, main.URL, main.URL+"/same-host", other.URL)
	_, _, err := f.Update()
	require.NoError(t, err)
	assert.EqualValues(t, 2, main.hits.Load())
	same := main.last.Load().(http.Header)
	assert.Equal(t, "Bearer t", same.Get("Authorization"))
	got := other.last.Load().(http.Header)
	assert.Empty(t, got.Get("Authorization"))
	assert.Empty(t, got.Get("Cookie"))
	assert.Equal(t, "ua", got.Get("User-Agent"))
	assert.Equal(t, "id", got.Get("X-Hwid"))
	assert.Len(t, header, 4, "the configured headers must not change")
}

// inRead (subscription-userinfo) sees only the answer that is used.
func TestFallbackInRead(t *testing.T) {
	info := func(v, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("subscription-userinfo", v)
			_, _ = w.Write([]byte(body))
		}
	}
	main, backup := newSource(t, info("bad", "garbage")), newSource(t, info("good", "ok"))
	f, v := newFallbackFetcher(t, 5*time.Second, 0, nil, main.URL, backup.URL)
	var seen []string
	v.SetInRead(func(r *mHttp.Response) { seen = append(seen, r.Header.Get("subscription-userinfo")) })
	_, _, err := f.Update()
	require.NoError(t, err)
	assert.Equal(t, []string{"good"}, seen)
}

// Every address gets only the ETag it sent itself, and only while the loaded
// document is the one that tag belongs to.
func TestFallbackETagPerURL(t *testing.T) {
	old := ETag()
	SetETag(true)
	defer SetETag(old)

	var mainUp atomic.Bool
	mainUp.Store(true)
	tagged := func(up *atomic.Bool, tag, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if up != nil && !up.Load() {
				w.WriteHeader(503)
				return
			}
			w.Header().Set("ETag", tag)
			if r.Header.Get("If-None-Match") == tag {
				w.WriteHeader(304)
				return
			}
			_, _ = w.Write([]byte(body))
		}
	}
	main, backup := newSource(t, tagged(&mainUp, `"m"`, "ok main")), newSource(t, tagged(nil, `"b"`, "ok backup"))
	f, _ := newFallbackFetcher(t, 5*time.Second, 0, nil, main.URL, backup.URL)
	sent := func(s *source) string { return s.last.Load().(http.Header).Get("If-None-Match") }
	update := func(want string, wantSame bool) {
		t.Helper()
		got, same, err := f.Update()
		require.NoError(t, err)
		assert.Equal(t, wantSame, same)
		assert.Equal(t, want, got)
	}

	update("ok main", false)
	update("", true) // 304 of the main address
	assert.Equal(t, `"m"`, sent(main))

	mainUp.Store(false)
	update("ok backup", false)
	assert.Empty(t, sent(backup))
	update("", true) // 304 of the fallback address
	assert.Equal(t, `"b"`, sent(backup))

	mainUp.Store(true)
	update("ok main", false) // its tag is known, but another document is loaded
	assert.Empty(t, sent(main))
}

func TestFallbackCheck(t *testing.T) {
	main, backup := newSource(t, serve("ok empty")), newSource(t, serve("ok full"))
	f, _ := newFallbackFetcher(t, 5*time.Second, 0, nil, main.URL, backup.URL)
	f.SetFallbackCheck(func(s string) error {
		if s == "ok empty" {
			return errors.New("empty")
		}
		return nil
	})
	got, _, err := f.Update()
	require.NoError(t, err)
	assert.Equal(t, "ok full", got)
}

func TestParseFallbackURLs(t *testing.T) {
	urls, err := ParseFallbackURLs("https://a.example/x", []string{"https://a.example/x", " https://b.example/x ", "http://c.example", "https://b.example/x"})
	require.NoError(t, err)
	assert.Equal(t, []string{"https://b.example/x", "http://c.example"}, urls)

	for _, bad := range []string{"", "socks5://b.example/secret", "file:///secret", "b.example/secret", "https:///secret", "https://b.example/%zz?secret"} {
		_, err := ParseFallbackURLs("https://a.example/x", []string{bad})
		require.ErrorContains(t, err, "entry 1", bad)
		assert.NotContains(t, err.Error(), "secret")
	}

	many := make([]string, MaxFallbackURLs+1)
	for i := range many {
		many[i] = "https://b.example/" + strings.Repeat("x", i)
	}
	_, err = ParseFallbackURLs("", many)
	assert.Error(t, err)
	_, err = ParseFallbackURLs("", many[1:])
	assert.NoError(t, err)
}

// Read of a vehicle on its own (no fetcher) falls back too.
func TestFallbackVehicleRead(t *testing.T) {
	main, backup := newSource(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }), newSource(t, serve("anything"))
	v := NewHTTPVehicle(main.URL, "", "", nil, 5*time.Second, 0)
	v.SetFallbackURLs("test", []string{backup.URL})
	buf, _, err := v.Read(context.Background(), utils.HashType{})
	require.NoError(t, err)
	assert.Equal(t, "anything", string(buf))
}
