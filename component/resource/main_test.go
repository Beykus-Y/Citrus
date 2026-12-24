package resource

import (
	"os"
	"testing"

	"github.com/metacubex/mihomo/component/profile/cachefile"
	C "github.com/metacubex/mihomo/constant"
)

// TestMain gives the tests a home directory of their own: the cache file
// opens there once per process and must be closed before the directory goes.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "citrus-test-*")
	if err != nil {
		panic(err)
	}
	C.SetHomeDir(dir)
	code := m.Run()
	_ = cachefile.Cache().Close()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
