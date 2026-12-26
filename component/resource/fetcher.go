package resource

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/eventbus"
	"github.com/metacubex/mihomo/component/slowdown"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/fswatch"
	"github.com/samber/lo"
)

type Parser[V any] func([]byte) (V, error)
type BundleFile func() (fs.File, error)

type Fetcher[V any] struct {
	ctx          context.Context
	ctxCancel    context.CancelFunc
	resourceType string
	name         string
	vehicle      P.Vehicle
	bundleFile   BundleFile
	updatedAt    time.Time
	hash         utils.HashType
	parser       Parser[V]
	interval     time.Duration
	onUpdate     func(V)
	watcher      *fswatch.Watcher
	// loadBufMutex guards hash and updatedAt too: an update from the API
	// runs while the pull loop or the file watcher runs one of their own.
	loadBufMutex sync.Mutex
	backoff      slowdown.Backoff
	// fallbackCheck, see SetFallbackCheck
	fallbackCheck func(V) error
}

func (f *Fetcher[V]) Name() string {
	return f.name
}

func (f *Fetcher[V]) Vehicle() P.Vehicle {
	return f.vehicle
}

func (f *Fetcher[V]) VehicleType() P.VehicleType {
	return f.vehicle.Type()
}

func (f *Fetcher[V]) UpdatedAt() time.Time {
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()
	return f.updatedAt
}

func (f *Fetcher[V]) setUpdatedAt(t time.Time) {
	f.loadBufMutex.Lock()
	f.updatedAt = t
	f.loadBufMutex.Unlock()
}

func (f *Fetcher[V]) Initial() (V, error) {
	if stat, fErr := os.Stat(f.vehicle.Path()); fErr == nil {
		// local file exists, use it first
		buf, err := os.ReadFile(f.vehicle.Path())
		modTime := stat.ModTime()
		contents, _, err := f.loadBuf(buf, utils.MakeHash(buf), false)
		f.setUpdatedAt(modTime) // reset updatedAt to file's modTime

		if err == nil {
			err = f.startPullLoop(time.Since(modTime) > f.interval)
			if err != nil {
				return lo.Empty[V](), err
			}
			return contents, nil
		}
	}

	// parse local file error, fallback to bundle file
	if f.bundleFile != nil {
		// bundle file exists, use it first
		if file, fErr := f.bundleFile(); fErr == nil {
			defer file.Close()
			buf, err := io.ReadAll(file)
			var modTime time.Time
			if stat, sErr := file.Stat(); sErr == nil {
				modTime = stat.ModTime()
			}
			contents, _, err := f.loadBuf(buf, utils.MakeHash(buf), true)
			f.setUpdatedAt(modTime) // reset updatedAt to file's modTime

			if err == nil {
				log.Infoln("[Provider] %s extract successful from bundle file", f.Name())
				err = f.startPullLoop(time.Since(modTime) > f.interval)
				if err != nil {
					return lo.Empty[V](), err
				}
				return contents, nil
			}
			log.Warnln("[Provider] %s read bundle file error: %s", f.Name(), err.Error())
		} else {
			log.Warnln("[Provider] %s read bundle file error: %s", f.Name(), fErr.Error())
		}
	}

	// parse local file error, fallback to remote
	contents, _, updateErr := f.Update()

	// start the pull loop even if f.Update() failed
	err := f.startPullLoop(false)
	if err != nil {
		return lo.Empty[V](), err
	}

	if updateErr != nil {
		return lo.Empty[V](), updateErr
	}

	return contents, nil
}

func (f *Fetcher[V]) Update() (V, bool, error) {
	f.loadBufMutex.Lock()
	oldHash := f.hash
	f.loadBufMutex.Unlock()
	if vehicle, ok := f.vehicle.(*HTTPVehicle); ok && vehicle.HasFallback() {
		return f.updateWithFallback(vehicle, oldHash)
	}
	buf, hash, err := f.vehicle.Read(f.ctx, oldHash)
	if err != nil {
		f.backoff.AddAttempt() // add a failed attempt to backoff
		f.publishUpdate(false, err)
		return lo.Empty[V](), false, err
	}
	contents, same, err := f.loadBuf(buf, hash, f.vehicle.Type() != P.File)
	f.publishUpdate(same, err)
	return contents, same, err
}

// updateWithFallback is Update for a vehicle with fallback addresses: a
// document that does not parse, or that the content check refuses, moves on to
// the next address like a failed download.
func (f *Fetcher[V]) updateWithFallback(vehicle *HTTPVehicle, oldHash utils.HashType) (V, bool, error) {
	var contents V
	parsed := false
	buf, hash, err := vehicle.ReadAccepted(f.ctx, oldHash, func(buf []byte, hash utils.HashType) error {
		f.loadBufMutex.Lock()
		defer f.loadBufMutex.Unlock()
		if buf == nil || f.hash.Equal(hash) { // unchanged
			return nil
		}
		v, err := f.parse(buf)
		if err == nil && f.fallbackCheck != nil {
			err = f.fallbackCheck(v)
		}
		if err == nil {
			contents, parsed = v, true
		}
		return err
	})
	if err != nil {
		f.backoff.AddAttempt() // one failed attempt, however many addresses
		f.publishUpdate(false, err)
		return lo.Empty[V](), false, err
	}
	contents, same, err := f.loadParsed(buf, hash, true, func() (V, error) {
		if parsed {
			return contents, nil
		}
		return f.parse(buf) // f.hash has changed since the check above
	})
	f.publishUpdate(same, err)
	return contents, same, err
}

// SetFallbackCheck sets a check of a parsed document that decides, with
// fallback addresses only, whether to take it or to try the next address.
func (f *Fetcher[V]) SetFallbackCheck(check func(V) error) { f.fallbackCheck = check }

// SetResourceType sets the kind of the resource ("proxy", "rule") that the
// provider.update events report.
func (f *Fetcher[V]) SetResourceType(t string) { f.resourceType = t }

// publishUpdate reports the result of an update on the event stream.
func (f *Fetcher[V]) publishUpdate(same bool, err error) {
	if !eventbus.Enabled(eventbus.TypeProviderUpdate) {
		return
	}
	d := eventbus.ProviderUpdate{Name: f.name, Kind: f.resourceType, Vehicle: f.vehicle.Type().String(), Status: eventbus.StatusOK, Changed: !same}
	if err != nil {
		d.Status, d.Error, d.Changed = eventbus.StatusError, err.Error(), false
	}
	eventbus.Publish(eventbus.TypeProviderUpdate, d)
}

func (f *Fetcher[V]) SideUpdate(buf []byte) (V, bool, error) {
	return f.loadBuf(buf, utils.MakeHash(buf), true)
}

func (f *Fetcher[V]) loadBuf(buf []byte, hash utils.HashType, updateFile bool) (V, bool, error) {
	return f.loadParsed(buf, hash, updateFile, func() (V, error) { return f.parse(buf) })
}

// loadParsed is loadBuf with the parsing of buf left to parse.
func (f *Fetcher[V]) loadParsed(buf []byte, hash utils.HashType, updateFile bool, parse func() (V, error)) (V, bool, error) {
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()

	now := time.Now()
	if f.hash.Equal(hash) {
		if updateFile {
			_ = os.Chtimes(f.vehicle.Path(), now, now)
		}
		f.updatedAt = now
		f.backoff.Reset() // no error, reset backoff
		return lo.Empty[V](), true, nil
	}

	if buf == nil { // f.hash has been changed between f.vehicle.Read but should not happen (cause by concurrent)
		return lo.Empty[V](), true, nil
	}

	contents, err := parse()
	if err != nil {
		f.backoff.AddAttempt() // add a failed attempt to backoff
		return lo.Empty[V](), false, err
	}
	f.backoff.Reset() // no error, reset backoff

	if updateFile {
		if err = f.vehicle.Write(buf); err != nil {
			return lo.Empty[V](), false, err
		}
	}
	f.updatedAt = now
	f.hash = hash

	if f.onUpdate != nil {
		f.onUpdate(contents)
	}

	return contents, false, nil
}

// parse runs the parser and turns a panic into an error. The buffer comes
// from a remote or user-supplied file, so a parser bug on malformed input
// must fail this load instead of taking down the process (and, for a file
// fetched again on every start, keeping it in a crash loop).
func (f *Fetcher[V]) parse(buf []byte) (contents V, err error) {
	defer func() {
		if r := recover(); r != nil {
			contents, err = lo.Empty[V](), fmt.Errorf("parse %s: %v", f.name, r)
		}
	}()
	return f.parser(buf)
}

// Cancel stops in-flight reads. Unlike Close it does not touch the watcher and
// may run concurrently with Initial. The owner still calls Close after Initial joins.
func (f *Fetcher[V]) Cancel() { f.ctxCancel() }

func (f *Fetcher[V]) Close() error {
	f.ctxCancel()
	if f.watcher != nil {
		_ = f.watcher.Close()
	}
	return nil
}

func (f *Fetcher[V]) pullLoop(forceUpdate bool) {
	initialInterval := f.interval - time.Since(f.UpdatedAt())
	if initialInterval > f.interval {
		initialInterval = f.interval
	}

	if forceUpdate {
		log.Warnln("[Provider] %s not updated for a long time, force refresh", f.Name())
		f.updateWithLog()
	}
	if attempt := f.backoff.Attempt(); attempt > 0 { // f.Update() was failed, decrease the interval from backoff to achieve fast retry
		if duration := f.backoff.ForAttempt(attempt); duration < initialInterval {
			initialInterval = duration
		}
	}

	timer := time.NewTimer(initialInterval)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			f.updateWithLog()
			interval := f.interval
			if attempt := f.backoff.Attempt(); attempt > 0 { // f.Update() was failed, decrease the interval from backoff to achieve fast retry
				if duration := f.backoff.ForAttempt(attempt); duration < interval {
					interval = duration
				}
			}
			timer.Reset(interval)
		case <-f.ctx.Done():
			return
		}
	}
}

func (f *Fetcher[V]) startPullLoop(forceUpdate bool) (err error) {
	// pull contents automatically
	if f.vehicle.Type() == P.File {
		f.watcher, err = fswatch.NewWatcher(fswatch.Options{
			Path:     []string{f.vehicle.Path()},
			Callback: f.updateCallback,
		})
		if err != nil {
			return err
		}
		err = f.watcher.Start()
		if err != nil {
			return err
		}
	} else if f.interval > 0 {
		go f.pullLoop(forceUpdate)
	}
	return
}

func (f *Fetcher[V]) updateCallback(path string) {
	f.updateWithLog()
}

func (f *Fetcher[V]) updateWithLog() {
	_, same, err := f.Update()
	if err != nil {
		log.Errorln("[Provider] %s pull error: %s", f.Name(), err.Error())
		return
	}

	if same {
		log.Debugln("[Provider] %s's content doesn't change", f.Name())
		return
	}

	log.Infoln("[Provider] %s's content update", f.Name())
	return
}

func NewFetcher[V any](name string, interval time.Duration, vehicle P.Vehicle, bundleFile BundleFile, parser Parser[V], onUpdate func(V)) *Fetcher[V] {
	ctx, cancel := context.WithCancel(context.Background())
	minBackoff := 10 * time.Second
	if interval < minBackoff {
		minBackoff = interval
	}
	return &Fetcher[V]{
		ctx:        ctx,
		ctxCancel:  cancel,
		name:       name,
		bundleFile: bundleFile,
		vehicle:    vehicle,
		parser:     parser,
		onUpdate:   onUpdate,
		interval:   interval,
		backoff: slowdown.Backoff{
			Factor: 2,
			Jitter: false,
			Min:    minBackoff,
			Max:    interval,
		},
	}
}
