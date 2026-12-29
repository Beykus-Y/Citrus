package dialer

import (
	"time"

	"github.com/metacubex/mihomo/common/atomic"
)

var connectBudget atomic.TypedValue[time.Duration]

// SetConnectBudget records how long the tunnel lets one TCP connection take
// (tcp-connect-timeout), for those that judge the failures. 0 is the default.
func SetConnectBudget(d time.Duration) {
	connectBudget.Store(d)
}

// ConnectBudget returns what SetConnectBudget recorded.
func ConnectBudget() time.Duration {
	return connectBudget.Load()
}
