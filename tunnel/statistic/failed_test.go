package statistic

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failedProxy struct {
	C.Proxy
	name, provider string
	next           C.Proxy
}

func (p *failedProxy) Name() string                     { return p.name }
func (p *failedProxy) ProxyInfo() C.ProxyInfo           { return C.ProxyInfo{ProviderName: p.provider} }
func (p *failedProxy) Unwrap(*C.Metadata, bool) C.Proxy { return p.next }

type failedRule struct {
	C.Rule
	typ     C.RuleType
	payload string
}

func (r failedRule) RuleType() C.RuleType { return r.typ }
func (r failedRule) Payload() string      { return r.payload }

func setFailed(t *testing.T, size int, maxAge time.Duration) *FailedHistory {
	t.Helper()
	SetFailedHistory(size, maxAge)
	t.Cleanup(func() { SetFailedHistory(0, 0) })
	return Failed()
}

func addFailed(h *FailedHistory, host string) {
	h.Add(&C.Metadata{Host: host, DstPort: 443}, nil, &failedProxy{name: "p"}, errors.New("refused"), time.Now())
}

func hosts(s *FailedSnapshot) string {
	var out []string
	for _, c := range s.Connections {
		out = append(out, c.Metadata.Host)
	}
	return strings.Join(out, " ")
}

func TestFailedHistoryBounds(t *testing.T) {
	assert.Nil(t, Failed(), "off by default")
	h := setFailed(t, 3, time.Hour)
	assert.Equal(t, "", hosts(h.Snapshot(0)))
	for i := 1; i <= 5; i++ {
		addFailed(h, strconv.Itoa(i))
	}
	assert.Equal(t, "3 4 5", hosts(h.Snapshot(0)))
	assert.Equal(t, "4 5", hosts(h.Snapshot(2)))
	assert.Equal(t, "3 4 5", hosts(h.Snapshot(100)))
	assert.EqualValues(t, 5, h.Snapshot(1).FailedTotal)

	h.Clear()
	assert.Empty(t, h.Snapshot(0).Connections)
	assert.EqualValues(t, 5, h.Snapshot(0).FailedTotal)
	addFailed(h, "6")
	assert.Equal(t, "6", hosts(h.Snapshot(0)))

	SetFailedHistory(3, time.Hour) // a reload that changes nothing keeps it
	assert.Same(t, h, Failed())
	SetFailedHistory(0, 0)
	assert.Nil(t, Failed())
	addFailed(h, "late") // a dial that began while it was on
	assert.Zero(t, h.count)
	for _, e := range h.ring {
		assert.Nil(t, e.fc)
	}
	b, err := json.Marshal(h.Snapshot(0))
	require.NoError(t, err)
	assert.JSONEq(t, `{"failedTotal":6,"connections":[]}`, string(b))
}

// The entries leave the memory when their time is over, without a request.
func TestFailedHistoryExpires(t *testing.T) {
	h := setFailed(t, 10, 100*time.Millisecond)
	addFailed(h, "a")
	time.Sleep(60 * time.Millisecond)
	addFailed(h, "b")
	require.Eventually(t, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.count != 0 || h.timer != nil {
			return false
		}
		for _, e := range h.ring {
			if e.fc != nil {
				return false
			}
		}
		return true
	}, 5*time.Second, 5*time.Millisecond)
	addFailed(h, "c")
	assert.Equal(t, "c", hosts(h.Snapshot(0)))
}

func TestFailedConnectionKeepsNoClient(t *testing.T) {
	h := setFailed(t, 10, time.Hour)
	node := &failedProxy{name: "node", provider: "sub"}
	group := &failedProxy{name: "group", next: node}
	md := &C.Metadata{
		NetWork: C.TCP, Type: C.VLESS, Host: "site.example", DstPort: 443, InName: "vless-in", InUser: "alice-user",
		SrcIP: netip.MustParseAddr("203.0.113.7"), SrcPort: 50123, InIP: netip.MustParseAddr("203.0.113.8"),
		Process: "alice.exe", ProcessPath: "/home/alice/alice.exe", Uid: 1007, SrcIPASN: "AS203", SrcGeoIP: []string{"nl"},
	}
	h.Add(md, failedRule{typ: C.InUser, payload: "alice-user"}, group, errors.New("connection refused"), time.Now().Add(-1500*time.Millisecond))
	h.Add(md, failedRule{typ: C.DomainSuffix, payload: "example"}, node, errors.New("x"), time.Now())

	s := h.Snapshot(0)
	fc := s.Connections[0]
	assert.Equal(t, C.Chain{"node", "group"}, fc.Chain)
	assert.Equal(t, C.Chain{"sub", ""}, fc.ProviderChain)
	assert.Equal(t, "InUser", fc.Rule)
	assert.Empty(t, fc.RulePayload)
	assert.GreaterOrEqual(t, fc.DurationMs, int64(1500))
	assert.Equal(t, "example", s.Connections[1].RulePayload)

	b, err := json.Marshal(s)
	require.NoError(t, err)
	for _, secret := range []string{"alice", "203.0.113", "50123", "1007", "AS203", `"nl"`} {
		assert.NotContains(t, string(b), secret)
	}
	assert.Contains(t, string(b), "site.example")
	assert.Contains(t, string(b), "vless-in")
}

func TestRedactError(t *testing.T) {
	for in, want := range map[string]string{
		"dial tcp 192.0.2.1:443: connect: connection refused":               "dial tcp 192.0.2.1:443: connect: connection refused",
		`Get "https://u:p@h.example:8443/s3cret?ed=1": EOF`:                 `Get "https://h.example:8443/***": EOF`,
		"wss://h.example/s3cret-path failed":                                "wss://h.example/*** failed",
		"socks5://user:s3cret@192.0.2.1:1080 refused":                       "socks5://192.0.2.1:1080 refused",
		"bad password=s3cret, token: s3cret":                                "bad password=***, token: ***",
		`{"password":"s3cret"}`:                                             `{"password":***"}`,
		"Authorization: Bearer s3cret":                                      "Authorization: ***",
		"private-key: s3cret":                                               "private-key: ***",
		"user 0f4e7a1c-1111-2222-3333-444455556666 rejected":                "user *** rejected",
		"line\nbreak \xff":                                                  "line break ?",
		"authentication failed: unexpected token type in the server answer": "authentication failed: unexpected token type in the server answer",
	} {
		assert.Equal(t, want, redactError(errors.New(in)), in)
	}
	assert.Empty(t, redactError(nil))
	long := redactError(errors.New(strings.Repeat("я", 1<<20)))
	assert.LessOrEqual(t, len(long), maxFailedError+3)
	assert.True(t, strings.HasSuffix(long, "я..."))
}

func TestFailedHistoryConcurrent(t *testing.T) {
	setFailed(t, 5, time.Millisecond)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				if h := Failed(); h != nil {
					addFailed(h, "x")
					assert.LessOrEqual(t, len(h.Snapshot(0).Connections), 6)
				}
				if j%50 == 0 {
					SetFailedHistory(5+i%2, time.Millisecond)
				}
			}
		}()
	}
	wg.Wait()
}

func BenchmarkFailedOff(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if Failed() != nil {
			b.Fatal("on")
		}
	}
}

func BenchmarkFailedAdd(b *testing.B) {
	SetFailedHistory(200, time.Hour)
	defer SetFailedHistory(0, 0)
	h := Failed()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		addFailed(h, "x")
	}
}
