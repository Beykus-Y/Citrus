package tunnel

var MayNeedHandshake = mayNeedHandshake

// OverrideTUNUDPSessionLimit changes the limit on TUN UDP sessions until the
// returned function restores the previous one.
func OverrideTUNUDPSessionLimit(limit int) (restore func()) {
	previous := tunUDPSessions.setLimit(limit)
	return func() { tunUDPSessions.setLimit(previous) }
}

// TUNUDPSessionCount returns how many TUN UDP sessions count against the limit.
func TUNUDPSessionCount() int {
	return tunUDPSessions.count()
}
