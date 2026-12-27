package constant

import "errors"

// GroupDialError is a failed dial of a group that picks a proxy anew for every
// connection. It keeps the proxy: asking the group again names another one.
type GroupDialError struct {
	Group string // name of the group
	Proxy Proxy  // the one it had picked
	Err   error
}

func (e *GroupDialError) Error() string { return e.Err.Error() }
func (e *GroupDialError) Unwrap() error { return e.Err }

// PickedBy returns the proxy group had picked for the dial that failed with
// err, or nil when err does not tell.
func PickedBy(err error, group string) Proxy {
	var e *GroupDialError
	for errors.As(err, &e) {
		if e.Group == group {
			return e.Proxy
		}
		err = e.Err
	}
	return nil
}

// ConnError is an error of a connection that was dialed and failed before it
// was used, in the handshake sent with the first write.
type ConnError struct {
	Chains         Chain
	ProviderChains Chain
	Err            error
}

func (e *ConnError) Error() string { return e.Err.Error() }
func (e *ConnError) Unwrap() error { return e.Err }
