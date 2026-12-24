package sdk

import (
	"sync"

	"github.com/metacubex/mihomo/common/observable"
	"github.com/metacubex/mihomo/log"
)

const logCapacity = 256
const maxLogChars = 2048

var (
	logMu      sync.Mutex
	logEntries []log.Event
	logSub     observable.Subscription[log.Event]
	logDone    chan struct{}
)

// Keep only recent, bounded log entries. Never invoke host callbacks in the
// logger or hold the SDK lifecycle lock from the consumer goroutine.
func startLogCapture() {
	logMu.Lock()
	logEntries = make([]log.Event, 0, logCapacity)
	logMu.Unlock()
	logSub = log.Subscribe()
	logDone = make(chan struct{})
	sub, done := logSub, logDone
	go func() {
		defer close(done)
		for ev := range sub {
			if ev.LogLevel < log.Level() {
				continue
			}
			if len(ev.Payload) > maxLogChars {
				ev.Payload = ev.Payload[:maxLogChars] + "…"
			}
			logMu.Lock()
			if len(logEntries) == logCapacity {
				copy(logEntries, logEntries[1:])
				logEntries = logEntries[:logCapacity-1]
			}
			logEntries = append(logEntries, ev)
			logMu.Unlock()
		}
	}()
}
func stopLogCapture() {
	if logSub != nil {
		log.UnSubscribe(logSub)
		<-logDone
		logSub = nil
		logDone = nil
	}
}

// Logs returns a bounded JSON snapshot of recent core messages, including
// startup errors after the engine has stopped.
func Logs() (string, error) {
	logMu.Lock()
	defer logMu.Unlock()
	entries := make([]map[string]string, 0, len(logEntries))
	for _, e := range logEntries {
		if e.LogLevel < log.Level() {
			continue
		}
		entries = append(entries, map[string]string{"level": e.Type(), "message": e.Payload})
	}
	return jsonText(map[string]any{"logs": entries})
}
