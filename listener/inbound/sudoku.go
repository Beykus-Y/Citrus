package inbound

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/inbounduser"
	"github.com/metacubex/mihomo/listener/sudoku"
	"github.com/metacubex/mihomo/log"
	sudokut "github.com/metacubex/mihomo/transport/sudoku"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku"
)

type SudokuOption struct {
	BaseOption
	Key                    string                 `inbound:"key"`
	AEADMethod             string                 `inbound:"aead-method,omitempty"`
	PaddingMin             *int                   `inbound:"padding-min,omitempty"`
	PaddingMax             *int                   `inbound:"padding-max,omitempty"`
	TableType              string                 `inbound:"table-type,omitempty"` // "prefer_ascii", "prefer_entropy", or directional "up_ascii_down_entropy"/"up_entropy_down_ascii"
	HandshakeTimeoutSecond *int                   `inbound:"handshake-timeout,omitempty"`
	EnablePureDownlink     *bool                  `inbound:"enable-pure-downlink,omitempty"`
	CustomTable            string                 `inbound:"custom-table,omitempty"` // optional custom byte layout, e.g. xpxvvpvv
	CustomTables           []string               `inbound:"custom-tables,omitempty"`
	DisableHTTPMask        bool                   `inbound:"disable-http-mask,omitempty"`
	HTTPMaskMode           string                 `inbound:"http-mask-mode,omitempty"` // "legacy" (default), "stream", "poll", "auto"
	PathRoot               string                 `inbound:"path-root,omitempty"`      // optional first-level path prefix for HTTP tunnel endpoints
	Fallback               string                 `inbound:"fallback,omitempty"`
	HTTPMaskOptions        *SudokuHTTPMaskOptions `inbound:"httpmask,omitempty"`

	// sudoku v2, selected by users: key is then the server's private key.
	Users       []SudokuUser `inbound:"users,omitempty"`
	PaddingRate *float64     `inbound:"padding-rate,omitempty"` // in [0, 1]; Citrus: nil when not set, see ResolvePaddingRate
	UDPMode     string       `inbound:"udp-mode,omitempty"`     // native UDP, "on" (default), "off" or "force" (native UDP alone)

	// mihomo private extension (not the part of standard Sudoku protocol)
	MuxOption MuxOption `inbound:"mux-option,omitempty"`
}

type SudokuUser struct {
	Key   string `inbound:"key"` // the user's credential
	Alias string `inbound:"alias,omitempty"`
}

// SudokuHTTPMaskOptions serves sessions over HTTP too. Version 1 does unless
// disabled; version 2 only when it is given and not disabled, and takes
// disable only.
type SudokuHTTPMaskOptions struct {
	Disable  bool   `inbound:"disable,omitempty"`
	Mode     string `inbound:"mode,omitempty"`
	PathRoot string `inbound:"path-root,omitempty"`
}

func (o SudokuOption) Equal(config C.InboundConfig) bool {
	return optionToString(o) == optionToString(config)
}

type Sudoku struct {
	*Base
	config     *SudokuOption
	listeners  []C.Listener
	serverConf LC.SudokuServer
	usersMu    sync.Mutex // serializes SetUsers: there is a listener per address
}

func NewSudoku(options *SudokuOption) (*Sudoku, error) {
	if options.Key == "" {
		return nil, fmt.Errorf("sudoku inbound requires key")
	}
	base, err := newStreamBase(&options.BaseOption)
	if err != nil {
		return nil, err
	}
	// Citrus keeps padding-min and padding-max, read as padding-rate.
	paddingRate, legacy, err := sudokut.ResolvePaddingRate(options.PaddingRate, options.PaddingMin, options.PaddingMax)
	if err != nil {
		return nil, fmt.Errorf("sudoku inbound: %w", err)
	}
	if legacy {
		log.Warnln("Sudoku[%s] inbound: padding-min and padding-max are deprecated, read as padding-rate %v; set padding-rate instead", options.NameStr, paddingRate)
	}

	serverConf := LC.SudokuServer{
		Enable:                 true,
		Listen:                 base.RawAddress(),
		Key:                    options.Key,
		AEADMethod:             options.AEADMethod,
		PaddingRate:            paddingRate,
		TableType:              options.TableType,
		HandshakeTimeoutSecond: options.HandshakeTimeoutSecond,
		EnablePureDownlink:     options.EnablePureDownlink,
		CustomTable:            options.CustomTable,
		CustomTables:           options.CustomTables,
		DisableHTTPMask:        options.DisableHTTPMask,
		HTTPMaskMode:           options.HTTPMaskMode,
		PathRoot:               strings.TrimSpace(options.PathRoot),
		Fallback:               strings.TrimSpace(options.Fallback),
	}
	if hm := options.HTTPMaskOptions; hm != nil {
		serverConf.DisableHTTPMask = hm.Disable
		if hm.Mode != "" {
			serverConf.HTTPMaskMode = hm.Mode
		}
		if pr := strings.TrimSpace(hm.PathRoot); pr != "" {
			serverConf.PathRoot = pr
		}
	}
	serverConf.MuxOption = options.MuxOption.Build()
	if len(options.Users) > 0 {
		serverConf.Version = 2
		serverConf.PaddingRate = paddingRate
		serverConf.UDPMode = options.UDPMode
		hm := options.HTTPMaskOptions
		if hm != nil && (hm.Mode != "" || hm.PathRoot != "") {
			return nil, fmt.Errorf("sudoku inbound httpmask: mode and path-root are for version 1")
		}
		serverConf.DisableHTTPMask = hm == nil || hm.Disable
		for _, u := range options.Users {
			serverConf.Users = append(serverConf.Users, LC.SudokuUser{Key: u.Key, Alias: u.Alias})
		}
	} else if options.UDPMode != "" {
		return nil, fmt.Errorf("udp-mode is for sudoku v2, which takes users")
	}

	return &Sudoku{
		Base:       base,
		config:     options,
		serverConf: serverConf,
	}, nil
}

// Config implements constant.InboundListener
func (s *Sudoku) Config() C.InboundConfig {
	return s.config
}

// Address implements constant.InboundListener
func (s *Sudoku) Address() string {
	var addrList []string
	for _, l := range s.listeners {
		addrList = append(addrList, l.Address())
	}
	return strings.Join(addrList, ",")
}

// Listen implements constant.InboundListener
func (s *Sudoku) Listen(tunnel C.Tunnel) error {
	if s.serverConf.Key == "" {
		return fmt.Errorf("sudoku inbound requires key")
	}

	var errs []error
	lc := s.ListenConfig()
	for _, addr := range strings.Split(s.RawAddress(), ",") {
		conf := s.serverConf
		conf.Listen = addr

		l, err := sudoku.New(conf, lc, tunnel, s.Additions()...)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s.listeners = append(s.listeners, l)
	}
	if len(errs) > 0 {
		_ = s.Close() // the addresses already listening
		return errors.Join(errs...)
	}

	log.Infoln("Sudoku[%s] inbound listening at: %s", s.Name(), s.Address())
	return nil
}

// Close implements constant.InboundListener
func (s *Sudoku) Close() error {
	var errs []error
	for _, l := range s.listeners {
		if err := l.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

var _ C.InboundListener = (*Sudoku)(nil)

// Users implements constant.InboundUserUpdater. Only version 2 has users.
func (s *Sudoku) Users() []C.InboundUser {
	return listenerUsers(s.userListeners(), func() []C.InboundUser {
		users := make([]tsudoku.User, len(s.config.Users))
		for i, u := range s.config.Users {
			users[i] = tsudoku.User{Credential: u.Key, Name: u.Alias}
		}
		return tsudoku.InboundUsers(users)
	})
}

// SetUsers implements constant.InboundUserUpdater
func (s *Sudoku) SetUsers(users []C.InboundUser) error {
	s.usersMu.Lock()
	defer s.usersMu.Unlock()
	return setListenerUsers(s.Name(), s.userListeners(), users)
}

// SameExceptUsers implements constant.InboundUserUpdater
func (s *Sudoku) SameExceptUsers(config C.InboundConfig) bool {
	// users select version 2 of the protocol: without users on both sides
	// it is not a change of users
	other, ok := config.(*SudokuOption)
	return ok && len(s.config.Users) > 0 && len(other.Users) > 0 && equalExceptUsers(s.config, other)
}

// InboundUsers implements constant.InboundUserLister
func (s *Sudoku) InboundUsers() []string { return userNames(s.Users()) }

var _ C.InboundUserUpdater = (*Sudoku)(nil)
var _ C.InboundUserLister = (*Sudoku)(nil)

// userListeners returns the listeners as one userReplacer, nil when s does
// not listen.
func (s *Sudoku) userListeners() any {
	if len(s.listeners) == 0 {
		return nil
	}
	return sudokuListeners(s.listeners)
}

// sudokuListeners are the listeners of the addresses of an inbound, which
// have the same users.
type sudokuListeners []C.Listener

func (ls sudokuListeners) Users() []C.InboundUser {
	return ls[0].(userReplacer).Users()
}

// ReplaceUsers fails on the first listener or on none: they validate alike.
func (ls sudokuListeners) ReplaceUsers(users []C.InboundUser) (change inbounduser.Change, err error) {
	for i, l := range ls {
		c, err := l.(userReplacer).ReplaceUsers(users)
		if err != nil {
			return inbounduser.Change{}, err
		}
		if i == 0 {
			change = c
		}
	}
	return change, nil
}
