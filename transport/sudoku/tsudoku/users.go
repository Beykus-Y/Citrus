package tsudoku

// Citrus: the users can be replaced while the server runs. A session, over
// TCP, httpht or native UDP, is bound to the user that opened it and ends,
// with its streams, when that user is removed, renamed or gets another
// credential.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbounduser"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"

	"github.com/metacubex/quic-go"
)

var errRevoked = errors.New("sudoku: the user was removed or changed during the handshake")

// userKey keys the users by the UID that a client hello names.
func userKey(user C.InboundUser) (session.UID, error) {
	return session.CredentialUID(user.Secret)
}

// InboundUsers converts users: Name is the name, or the UID in hex by
// default, Secret is the credential.
func InboundUsers(users []User) []C.InboundUser {
	converted := make([]C.InboundUser, len(users))
	for i, u := range users {
		converted[i] = C.InboundUser{Name: u.Name, Secret: u.Credential}
		if u.Name == "" {
			if uid, err := session.CredentialUID(u.Credential); err == nil {
				converted[i].Name = hex.EncodeToString(uid[:])
			}
		}
	}
	return converted
}

func credentials(users []C.InboundUser) []string {
	creds := make([]string, len(users))
	for i, u := range users {
		creds[i] = u.Secret
	}
	return creds
}

// Users returns the current users, as InboundUsers does.
func (s *Server) Users() []C.InboundUser { return s.users.Users() }

// ReplaceUsers swaps the users; the sessions of the removed and changed
// users are closed. On error nothing changes.
func (s *Server) ReplaceUsers(users []C.InboundUser) (inbounduser.Change, error) {
	if err := inbounduser.NoFlow("sudoku", users); err != nil {
		return inbounduser.Change{}, err
	}
	s.usersMu.Lock()
	defer s.usersMu.Unlock()
	if _, err := inbounduser.Validate(userKey, users); err != nil {
		return inbounduser.Change{}, err
	}
	// The handshakes first: one that the old keys verified still has to find
	// its user in the set (entry), and bind to it.
	if err := s.hs.SetUsers(credentials(users)); err != nil {
		return inbounduser.Change{}, fmt.Errorf("%w: %s", C.ErrInvalidInboundUser, err)
	}
	return s.users.Replace(users)
}

// entry returns the entry of the user of a verified session, if the user
// still has the credential the session was verified against.
func (s *Server) entry(user session.User) (*inbounduser.Entry, bool) {
	e, ok := s.users.Lookup(user.UID)
	return e, ok && e.Secret() == user.Credential
}

// bind ties a verified session to its user: c is closed when the user is
// removed or changed.
func (s *Server) bind(user session.User, c io.Closer) (*inbounduser.Entry, func(), error) {
	e, ok := s.entry(user)
	if !ok {
		return nil, nil, errRevoked
	}
	release, ok := s.users.Bind(e, c)
	if !ok {
		return nil, nil, errRevoked
	}
	return e, release, nil
}

type quicCloser struct{ *quic.Conn }

func (c quicCloser) Close() error { return c.CloseWithError(0, "") }
