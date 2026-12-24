//go:build cgo && ((linux && !android) || (darwin && !ios) || windows)

// Package main exposes the process-wide Citrus SDK through C ABI v1.
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/metacubex/mihomo/sdk"
)

const (
	ok              = 0
	coreError       = 1
	invalidArgument = 2
	internalError   = 3
)

func setError(dst **C.char, err error) {
	if dst != nil {
		*dst = C.CString(err.Error())
	}
}

func clear(dst **C.char) {
	if dst != nil {
		*dst = nil
	}
}

func call(errOut **C.char, args []*C.char, fn func() error) (code C.int32_t) {
	clear(errOut)
	defer func() {
		if p := recover(); p != nil {
			// Do not leak YAML, credentials or other input via panic payloads.
			setError(errOut, errors.New("internal SDK panic; restart host before resuming"))
			code = internalError
		}
	}()
	for _, arg := range args {
		if arg == nil {
			setError(errOut, errors.New("required string argument is NULL"))
			return invalidArgument
		}
	}
	if err := fn(); err != nil {
		setError(errOut, err)
		return coreError
	}
	return ok
}

func query(out, errOut **C.char, fn func() (string, error)) C.int32_t {
	return queryWithArgs(out, errOut, nil, fn)
}

func queryWithArgs(out, errOut **C.char, args []*C.char, fn func() (string, error)) C.int32_t {
	clear(out)
	if out == nil || out == errOut {
		clear(errOut)
		setError(errOut, errors.New("result requires a separate non-NULL output pointer"))
		return invalidArgument
	}
	return call(errOut, args, func() error {
		value, err := fn()
		if err == nil {
			*out = C.CString(value)
		}
		return err
	})
}

//export citrus_abi_version
func citrus_abi_version() C.int32_t { return 1 }

//export citrus_free_string
func citrus_free_string(value *C.char) { C.free(unsafe.Pointer(value)) }

//export citrus_version
func citrus_version(out, errOut **C.char) C.int32_t {
	return query(out, errOut, func() (string, error) { return sdk.Version(), nil })
}

//export citrus_state
func citrus_state(out, errOut **C.char) C.int32_t {
	return query(out, errOut, func() (string, error) { return sdk.State(), nil })
}

//export citrus_initialize
func citrus_initialize(home *C.char, errOut **C.char) C.int32_t {
	return call(errOut, []*C.char{home}, func() error { return sdk.Initialize(C.GoString(home)) })
}

//export citrus_validate_config
func citrus_validate_config(yaml *C.char, errOut **C.char) C.int32_t {
	return call(errOut, []*C.char{yaml}, func() error { return sdk.ValidateConfig(C.GoString(yaml)) })
}

//export citrus_start
func citrus_start(yaml *C.char, tunFD C.int32_t, errOut **C.char) C.int32_t {
	return call(errOut, []*C.char{yaml}, func() error {
		if tunFD < -1 {
			return fmt.Errorf("invalid TUN descriptor: %d", tunFD)
		}
		return sdk.Start(C.GoString(yaml), int32(tunFD))
	})
}

//export citrus_restart
func citrus_restart(yaml *C.char, tunFD C.int32_t, errOut **C.char) C.int32_t {
	return call(errOut, []*C.char{yaml}, func() error {
		if tunFD < -1 {
			return fmt.Errorf("invalid TUN descriptor: %d", tunFD)
		}
		return sdk.Restart(C.GoString(yaml), int32(tunFD))
	})
}

//export citrus_update_config
func citrus_update_config(yaml *C.char, errOut **C.char) C.int32_t {
	return call(errOut, []*C.char{yaml}, func() error { return sdk.UpdateConfig(C.GoString(yaml)) })
}

//export citrus_stop
func citrus_stop(errOut **C.char) C.int32_t {
	return call(errOut, nil, sdk.Stop)
}

//export citrus_proxies
func citrus_proxies(out, errOut **C.char) C.int32_t { return query(out, errOut, sdk.Proxies) }

//export citrus_rules
func citrus_rules(out, errOut **C.char) C.int32_t { return query(out, errOut, sdk.Rules) }

//export citrus_connections
func citrus_connections(out, errOut **C.char) C.int32_t { return query(out, errOut, sdk.Connections) }

//export citrus_traffic
func citrus_traffic(out, errOut **C.char) C.int32_t { return query(out, errOut, sdk.Traffic) }

//export citrus_logs
func citrus_logs(out, errOut **C.char) C.int32_t { return query(out, errOut, sdk.Logs) }

//export citrus_select_proxy
func citrus_select_proxy(group, proxy *C.char, errOut **C.char) C.int32_t {
	return call(errOut, []*C.char{group, proxy}, func() error {
		return sdk.SelectProxy(C.GoString(group), C.GoString(proxy))
	})
}

//export citrus_set_mode
func citrus_set_mode(mode *C.char, errOut **C.char) C.int32_t {
	return call(errOut, []*C.char{mode}, func() error { return sdk.SetMode(C.GoString(mode)) })
}

//export citrus_close_connection
func citrus_close_connection(id *C.char, errOut **C.char) C.int32_t {
	return call(errOut, []*C.char{id}, func() error { return sdk.CloseConnection(C.GoString(id)) })
}

//export citrus_reset_network
func citrus_reset_network(errOut **C.char) C.int32_t {
	return call(errOut, nil, sdk.ResetNetwork)
}

//export citrus_control
func citrus_control(method, path, body *C.char, out, errOut **C.char) C.int32_t {
	return queryWithArgs(out, errOut, []*C.char{method, path}, func() (string, error) {
		return sdk.Control(C.GoString(method), C.GoString(path), C.GoString(body))
	})
}

var controlStreamHandles sync.Map // uint64 -> *sdk.ControlStream
var nextControlStreamHandle atomic.Uint64

//export citrus_control_stream_open
func citrus_control_stream_open(path *C.char, handle *C.uint64_t, errOut **C.char) C.int32_t {
	if handle == nil {
		clear(errOut)
		setError(errOut, errors.New("control stream output handle is NULL"))
		return invalidArgument
	}
	*handle = 0
	return call(errOut, []*C.char{path}, func() error {
		stream, err := sdk.OpenControlStream(C.GoString(path))
		if err != nil {
			return err
		}
		id := nextControlStreamHandle.Add(1)
		controlStreamHandles.Store(id, stream)
		*handle = C.uint64_t(id)
		return nil
	})
}

//export citrus_control_stream_next
func citrus_control_stream_next(handle C.uint64_t, out, errOut **C.char) C.int32_t {
	return query(out, errOut, func() (string, error) {
		stream, ok := controlStreamHandles.Load(uint64(handle))
		if !ok {
			return "", errors.New("unknown control stream handle")
		}
		return stream.(*sdk.ControlStream).Next()
	})
}

//export citrus_control_stream_close
func citrus_control_stream_close(handle C.uint64_t) {
	if stream, ok := controlStreamHandles.LoadAndDelete(uint64(handle)); ok {
		stream.(*sdk.ControlStream).Close()
	}
}

func main() {}
