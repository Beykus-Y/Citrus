package naive

// Citrus: the users can be replaced while the listener runs. A tunnel is
// bound to the user that opened it and ends when that user is removed or
// gets another password; the tunnels of the others stay, on the same
// connection too.

import (
	"errors"
	"strings"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbounduser"
)

// userKey keys the users by name: a CONNECT carries its username and
// password.
func userKey(user C.InboundUser) (string, error) {
	if user.Name == "" || strings.Contains(user.Name, ":") {
		return "", errors.New("naive: username must be nonempty and cannot contain a colon")
	}
	return user.Name, nil
}

// Users returns the current users (Name = username, Secret = password).
func (l *Listener) Users() []C.InboundUser { return l.users.Users() }

// ReplaceUsers swaps the users without closing the listener; the tunnels of
// the removed and changed users are closed.
func (l *Listener) ReplaceUsers(users []C.InboundUser) (inbounduser.Change, error) {
	if err := inbounduser.NoFlow("naive", users); err != nil {
		return inbounduser.Change{}, err
	}
	return l.users.Replace(users)
}

// streamAborter ends the HTTP/2 or HTTP/3 stream of a tunnel from outside
// its handler. Closing the request body alone would leave a Write waiting
// for a client that does not read.
type streamAborter struct{ c *streamConn }

func (a streamAborter) Close() error {
	a.c.endMu.Lock()
	defer a.c.endMu.Unlock()
	if a.c.ended {
		return nil
	}
	_ = a.c.controller.SetWriteDeadline(time.Now())
	return a.c.Close()
}
