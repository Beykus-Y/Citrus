package geodata_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/geodata"
	_ "github.com/metacubex/mihomo/component/geodata/memconservative"
	"github.com/metacubex/mihomo/component/geodata/router"
	_ "github.com/metacubex/mihomo/component/geodata/standard"
	"github.com/metacubex/mihomo/component/mmdb"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// database is one of the four kinds: its contents hold either the entry "old"
// or the entry "new", and holds tells which one the lookups see.
type database struct {
	init    func() error
	path    func() string
	url     func() string
	setURL  func(string)
	pin     func(string) geodata.VerificationPolicy
	datMode bool
	build   func(t *testing.T, entry string) []byte
	holds   func(t *testing.T, entry string) bool
}

// useURL sets the source and returns the one it replaces.
func (db database) useURL(url string) string {
	old := db.url()
	db.setURL(url)
	return old
}

func mustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	require.NoError(t, err)
	return b
}

func mmdbString(s string) []byte { return append([]byte{0x40 | byte(len(s))}, s...) }

// buildMMDB builds an IPv4 database whose 128.0.0.0/1 holds data, a value in
// the MaxMind DB format (component/mmdb has the same builder in its tests).
func buildMMDB(databaseType string, data []byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{0, 0, 1, 0, 0, 17})
	b.Write(make([]byte, 16))
	b.Write(data)
	b.WriteString("\xAB\xCD\xEFMaxMind.com")
	b.WriteByte(0xE0 | 6)
	for _, field := range []struct {
		name  string
		value []byte
	}{
		{"node_count", []byte{0xC1, 1}},
		{"record_size", []byte{0xA1, 24}},
		{"ip_version", []byte{0xA1, 4}},
		{"database_type", mmdbString(databaseType)},
		{"binary_format_major_version", []byte{0xA1, 2}},
		{"binary_format_minor_version", []byte{0xA0}},
	} {
		b.Write(mmdbString(field.name))
		b.Write(field.value)
	}
	return b.Bytes()
}

var databases = map[string]database{
	"geosite": {
		init: geodata.InitGeoSite, path: C.Path.GeoSite, url: geodata.GeoSiteUrl, setURL: geodata.SetGeoSiteUrl,
		pin: func(pin string) geodata.VerificationPolicy { return geodata.VerificationPolicy{GeoSite: pin} },
		build: func(t *testing.T, entry string) []byte {
			return mustMarshal(t, &router.GeoSiteList{Entry: []*router.GeoSite{{
				CountryCode: "CN",
				Domain:      []*router.Domain{{Type: router.Domain_Domain, Value: entry + ".test"}},
			}}})
		},
		holds: func(t *testing.T, entry string) bool {
			matcher, err := geodata.LoadGeoSiteMatcher("cn")
			require.NoError(t, err)
			return matcher.ApplyDomain(entry + ".test")
		},
	},
	"geoip": {
		init: geodata.InitGeoIP, path: C.Path.GeoIP, url: geodata.GeoIpUrl, setURL: geodata.SetGeoIpUrl, datMode: true,
		pin: func(pin string) geodata.VerificationPolicy { return geodata.VerificationPolicy{GeoIP: pin} },
		build: func(t *testing.T, entry string) []byte {
			return mustMarshal(t, &router.GeoIPList{Entry: []*router.GeoIP{{
				CountryCode: "CN",
				Cidr:        []*router.CIDR{{Ip: []byte{entry[0], 0, 0, 0}, Prefix: 8}},
			}}})
		},
		holds: func(t *testing.T, entry string) bool {
			matcher, err := geodata.LoadGeoIPMatcher("cn")
			require.NoError(t, err)
			return matcher.Match(netip.AddrFrom4([4]byte{entry[0], 1, 1, 1}))
		},
	},
	"mmdb": {
		init: geodata.InitGeoIP, path: C.Path.MMDB, url: geodata.MmdbUrl, setURL: geodata.SetMmdbUrl,
		pin:   func(pin string) geodata.VerificationPolicy { return geodata.VerificationPolicy{MMDB: pin} },
		build: func(_ *testing.T, entry string) []byte { return buildMMDB("sing-geoip", mmdbString(entry)) },
		holds: func(_ *testing.T, entry string) bool {
			codes := mmdb.LookupCode(net.IPv4(200, 1, 1, 1))
			return len(codes) == 1 && codes[0] == entry
		},
	},
	"asn": {
		init: geodata.InitASN, path: C.Path.ASN, url: geodata.ASNUrl, setURL: geodata.SetASNUrl,
		pin: func(pin string) geodata.VerificationPolicy { return geodata.VerificationPolicy{ASN: pin} },
		build: func(_ *testing.T, entry string) []byte {
			data := []byte{0xE0 | 2}
			for _, s := range []string{"asn", "AS1", "name", entry} {
				data = append(data, mmdbString(s)...)
			}
			return buildMMDB("ipinfo generic_asn_free.mmdb", data)
		},
		holds: func(_ *testing.T, entry string) bool {
			_, name := mmdb.LookupASN(net.IPv4(200, 1, 1, 1))
			return name == entry
		},
	},
}

// forEachDatabase runs f with an empty home directory and a source that
// serves the database *served.
func forEachDatabase(t *testing.T, f func(t *testing.T, db database, served *[]byte)) {
	for name, db := range databases {
		t.Run(name, func(t *testing.T) {
			home, mode, policy := C.Path.HomeDir(), geodata.GeodataMode(), geodata.CurrentVerificationPolicy()
			C.SetHomeDir(t.TempDir())
			geodata.SetGeodataMode(db.datMode)
			geodata.SetVerificationPolicy(geodata.VerificationPolicy{})
			geodata.ResetInit()
			var served []byte
			source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(served) }))
			db.setURL(source.URL)
			t.Cleanup(func() {
				source.Close()
				db.setURL("")
				// closes the readers: Windows does not delete a mapped file
				_ = mmdb.ReplaceIP(func() error { return nil })
				_ = mmdb.ReplaceASN(func() error { return nil })
				geodata.ResetInit()
				geodata.SetVerificationPolicy(policy)
				geodata.SetGeodataMode(mode)
				C.SetHomeDir(home)
			})
			f(t, db, &served)
		})
	}
}

func pinOf(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// A pin that a reload adds or changes holds for the database already in use:
// it is replaced by the pinned one, or the reload fails and the old database
// stays.
func TestInitChecksDatabaseAgainstChangedPin(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, db database, served *[]byte) {
		old, replacement := db.build(t, "old"), db.build(t, "new")
		require.NoError(t, os.WriteFile(db.path(), old, 0o644))
		require.NoError(t, db.init())
		require.True(t, db.holds(t, "old"))

		*served = replacement
		geodata.SetVerificationPolicy(db.pin(strings.Repeat("0", 64)))
		require.ErrorContains(t, db.init(), geodata.ErrAssetPinMismatch.Error())
		got, err := os.ReadFile(db.path())
		require.NoError(t, err)
		require.Equal(t, old, got, "a failed check changed the database")
		require.True(t, db.holds(t, "old"))

		geodata.SetVerificationPolicy(db.pin(pinOf(replacement)))
		require.NoError(t, db.init())
		got, err = os.ReadFile(db.path())
		require.NoError(t, err)
		require.Equal(t, replacement, got)
		require.True(t, db.holds(t, "new"), "lookups still use the database that failed the check")

		// With the same pin or without one there is nothing to download.
		*served = nil
		require.NoError(t, db.init())
		geodata.SetVerificationPolicy(geodata.VerificationPolicy{})
		require.NoError(t, db.init())

		// The pin holds again for a file replaced while there was none.
		require.NoError(t, os.WriteFile(db.path()+".tmp", append(old, 0), 0o644))
		require.NoError(t, mmdb.ReplaceIP(func() error {
			return mmdb.ReplaceASN(func() error { return os.Rename(db.path()+".tmp", db.path()) })
		}))
		*served = replacement
		geodata.SetVerificationPolicy(db.pin(pinOf(replacement)))
		require.NoError(t, db.init())
		require.True(t, db.holds(t, "new"))
	})
}

// At start, a cached database that fails the pin is replaced before anything
// is looked up in it.
func TestInitForgetsCachedDatabaseThatFailsPin(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, db database, served *[]byte) {
		*served = db.build(t, "new")
		require.NoError(t, os.WriteFile(db.path(), db.build(t, "old"), 0o644))
		geodata.SetVerificationPolicy(db.pin(pinOf(*served)))
		require.NoError(t, db.init())
		require.True(t, db.holds(t, "new"))
		require.False(t, db.holds(t, "old"), "lookups use the database that failed the check")
	})
}
