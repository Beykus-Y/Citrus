package geodata_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/updater"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// badSources are the sources no database may be taken from.
func badSources(t *testing.T, database []byte) map[string]string {
	t.Helper()
	serve := func(h http.HandlerFunc) string {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		return srv.URL
	}
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	return map[string]string{
		"unreachable": down.URL,
		"not found":   serve(http.NotFound),
		"corrupt":     serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>blocked</html>")) }),
		"truncated": serve(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100000")
			_, _ = w.Write(database)
		}),
	}
}

// requireHome checks that the home directory holds the database want and
// nothing else, or nothing at all when want is nil.
func requireHome(t *testing.T, db database, want []byte) {
	t.Helper()
	entries, err := os.ReadDir(C.Path.HomeDir())
	require.NoError(t, err)
	if want == nil {
		require.Empty(t, entries)
		return
	}
	require.Len(t, entries, 1, "files left behind")
	require.Equal(t, filepath.Base(db.path()), entries[0].Name())
	got, err := os.ReadFile(db.path())
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestInitWithoutDatabase(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, db database, served *[]byte) {
		*served = db.build(t, "new")
		for name, url := range badSources(t, *served) {
			good := db.useURL(url)
			require.Error(t, db.init(), name)
			requireHome(t, db, nil)
			db.setURL(good)
		}
		require.NoError(t, db.init())
		requireHome(t, db, *served)
		require.True(t, db.holds(t, "new"))
	})
}

func TestInitWithCachedDatabase(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, db database, _ *[]byte) {
		cached := db.build(t, "old")
		require.NoError(t, os.WriteFile(db.path(), cached, 0o644))
		db.useURL(badSources(t, nil)["unreachable"])
		require.NoError(t, db.init(), "a valid cached database needs no source")
		requireHome(t, db, cached)
		require.True(t, db.holds(t, "old"))
	})
}

func TestInitWithCorruptDatabase(t *testing.T) {
	forEachDatabase(t, func(t *testing.T, db database, served *[]byte) {
		corrupt := []byte("garbage!")
		require.NoError(t, os.WriteFile(db.path(), corrupt, 0o644))
		*served = db.build(t, "new")
		for name, url := range badSources(t, *served) {
			good := db.useURL(url)
			require.Error(t, db.init(), name)
			requireHome(t, db, corrupt)
			db.setURL(good)
		}
		require.NoError(t, db.init())
		requireHome(t, db, *served)
		require.True(t, db.holds(t, "new"))
	})
}

// An update from a bad source, or one that fails the pin, reports an error and
// leaves the database in use alone.
func TestUpdateKeepsDatabaseOnFailure(t *testing.T) {
	updates := map[string]func() error{
		"geosite": updater.UpdateGeoSite, "geoip": updater.UpdateGeoIp, "mmdb": updater.UpdateMMDB, "asn": updater.UpdateASN,
	}
	forEachDatabase(t, func(t *testing.T, db database, served *[]byte) {
		update := updates[filepath.Base(t.Name())]
		old := db.build(t, "old")
		require.NoError(t, os.WriteFile(db.path(), old, 0o644))
		require.NoError(t, db.init())
		*served = db.build(t, "new")
		for name, url := range badSources(t, *served) {
			good := db.useURL(url)
			require.Error(t, update(), name)
			requireHome(t, db, old)
			require.True(t, db.holds(t, "old"), name)
			db.setURL(good)
		}

		geodata.SetVerificationPolicy(db.pin(pinOf(old)))
		require.ErrorIs(t, update(), geodata.ErrAssetPinMismatch)
		requireHome(t, db, old)
		require.True(t, db.holds(t, "old"))

		geodata.SetVerificationPolicy(db.pin(pinOf(*served)))
		require.NoError(t, update())
		requireHome(t, db, *served)
		require.True(t, db.holds(t, "new"))
	})
}
