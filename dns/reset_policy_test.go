package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/trie"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// roamingUpstream keeps one connection, as DoH and DoQ do. After roam (the
// network changed) the connection answers nothing until it is reset.
type roamingUpstream struct {
	mu      sync.Mutex
	conn    *roamingConn
	resets  int
	queries chan struct{}
}

type roamingConn struct {
	dead   bool
	closed chan struct{}
}

func newRoamingUpstream() *roamingUpstream {
	return &roamingUpstream{conn: &roamingConn{closed: make(chan struct{})}, queries: make(chan struct{}, 64)}
}

func (u *roamingUpstream) roam() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.conn.dead = true
}

func (u *roamingUpstream) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	u.mu.Lock()
	conn, dead := u.conn, u.conn.dead
	u.mu.Unlock()
	u.queries <- struct{}{}
	if !dead {
		return answerA(m, freshIP, 60), nil
	}
	select {
	case <-conn.closed:
		return nil, errors.New("connection closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (u *roamingUpstream) Address() string { return "roaming" }

func (u *roamingUpstream) ResetConnection() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.resets++
	close(u.conn.closed)
	u.conn = &roamingConn{closed: make(chan struct{})}
}

func (u *roamingUpstream) resetCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.resets
}

type anyDomain struct{}

func (anyDomain) MatchDomain(string) bool { return true }

func triePolicyOf(t *testing.T, domain string, clients ...dnsClient) dnsPolicy {
	t.Helper()
	tr := trie.New[[]dnsClient]()
	require.NoError(t, tr.Insert(domain, clients))
	tr.Optimize()
	return domainTriePolicy{tr}
}

// The servers of nameserver-policy and proxy-server-nameserver-policy are on
// the old network as well after a network change: a query that waits on them is
// dropped, and the next one goes out on a new connection.
func TestResetConnectionResetsPolicyServers(t *testing.T) {
	const domain = "stale.example"
	for _, tc := range []struct {
		name   string
		policy func(c dnsClient) dnsPolicy
		proxy  bool
	}{
		{"nameserver-policy, domain", func(c dnsClient) dnsPolicy { return triePolicyOf(t, domain, c) }, false},
		{"nameserver-policy, wildcard", func(c dnsClient) dnsPolicy { return triePolicyOf(t, "+.example", c) }, false},
		{"nameserver-policy, rule-set or geosite", func(c dnsClient) dnsPolicy { return domainMatcherPolicy{anyDomain{}, []dnsClient{c}} }, false},
		{"proxy-server-nameserver-policy", func(c dnsClient) dnsPolicy { return triePolicyOf(t, domain, c) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := newRoamingUpstream()
			withPolicy := NewResolverFromClient(&fakeUpstream{})
			withPolicy.policy = []dnsPolicy{tc.policy(upstream)}
			rs := Resolvers{Resolver: withPolicy}
			if tc.proxy {
				rs = Resolvers{Resolver: NewResolverFromClient(&fakeUpstream{}), ProxyResolver: withPolicy}
			}

			upstream.roam()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ { // lookups in flight on the old network
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, _ = withPolicy.ExchangeContext(ctx, queryA())
				}()
			}
			defer func() { cancel(); wg.Wait() }()
			<-upstream.queries

			rs.ResetConnection()

			after, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			msg, err := withPolicy.ExchangeContext(after, queryA())
			require.NoError(t, err, "a query after the change still waits on the old connection")
			assert.Equal(t, freshIP, msgToIP(msg)[0])
			assert.Equal(t, 1, upstream.resetCount())
		})
	}
}

// The same for the resolvers NewResolver builds from a configuration, with the
// connections an idle DoT client keeps.
func TestResetConnectionClosesPolicyConnections(t *testing.T) {
	server := func(addr string) []NameServer { return []NameServer{{Net: "tls", Addr: addr}} }
	rs := NewResolver(Config{
		Main:              server("192.0.2.1:853"),
		Default:           server("192.0.2.2:853"),
		ProxyServer:       server("192.0.2.3:853"),
		Policy:            []Policy{{Domain: "+.example.com", NameServers: server("192.0.2.4:853")}, {Matcher: anyDomain{}, NameServers: server("192.0.2.5:853")}},
		ProxyServerPolicy: []Policy{{Domain: "proxy.example.com", NameServers: server("192.0.2.6:853")}},
	})
	var peers []net.Conn
	for _, clients := range [][]dnsClient{
		rs.Resolver.main, rs.defaultResolver.main, rs.ProxyResolver.main,
		rs.policy[0].Match("www.example.com"), rs.policy[1].Match("example.net"), rs.ProxyResolver.policy[0].Match("proxy.example.com"),
	} {
		require.Len(t, clients, 1)
		dot := clients[0].(*dnsOverTLS)
		conn, peer := net.Pipe()
		defer peer.Close()
		dot.connections.PushBack(conn)
		peers = append(peers, peer)
	}

	rs.ResetConnection()

	for i, peer := range peers {
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := peer.Read(make([]byte, 1))
		assert.ErrorContains(t, err, "EOF", "server %d keeps its connection", i)
	}
}
