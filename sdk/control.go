package sdk

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/hub/route"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

var controller = route.NewEmbeddedHandler()

// Control dispatches a local GET, PUT or DELETE to the core's controller
// handlers, without opening a socket. Non-2xx responses are returned as
// errors. Use OpenControlStream for /logs, /traffic and /events.
func Control(method, path, body string) (string, error) {
	ctx, release, err := beginControl()
	if err != nil {
		return "", err
	}
	defer release()
	return dispatchControl(ctx, method, path, body)
}

func dispatchControl(ctx context.Context, method, path, body string) (string, error) {
	request, err := controlRequest(ctx, method, path, body)
	if err != nil {
		return "", err
	}
	if streamingControlPath(request.URL.Path) {
		return "", errors.New("use OpenControlStream for streaming controls")
	}
	response := httptest.NewRecorder()
	controller.ServeHTTP(response, request)
	if response.Code < 200 || response.Code >= 300 {
		return "", controlStatusError(response.Code, response.Body.String())
	}
	return response.Body.String(), nil
}

func controlRequest(ctx context.Context, method, path, body string) (*http.Request, error) {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "#\r\n") {
		return nil, errors.New("control requires a relative controller path")
	}
	req, err := http.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func controlStatusError(status int, body string) error {
	return fmt.Errorf("control status %d: %s", status, strings.TrimSpace(body))
}

func streamingControlPath(path string) bool {
	return path == "/logs" || path == "/traffic" || path == "/events"
}

// ControlStream reads the native controller's newline-delimited JSON. A
// stream belongs to one SDK run and ends on Stop, reload or Close.
type ControlStream struct {
	ctx     context.Context
	cancel  context.CancelFunc
	reader  *io.PipeReader
	scanner *bufio.Scanner
	readMu  sync.Mutex
}

// OpenControlStream starts a native log, traffic or event stream. No network
// connection is created. The caller must Close the stream when done.
func OpenControlStream(path string) (*ControlStream, error) {
	ctx, release, err := beginControl()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	req, err := controlRequest(ctx, http.MethodGet, path, "")
	if err == nil && !streamingControlPath(req.URL.Path) {
		err = errors.New("streaming is available on /logs, /traffic and /events only")
	}
	if err != nil {
		cancel()
		release()
		return nil, err
	}

	reader, writer := io.Pipe()
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 4<<20)
	stop := context.AfterFunc(ctx, func() { _ = writer.Close() })
	go func() {
		defer release()
		defer stop()
		defer writer.Close()
		controller.ServeHTTP(&controlStreamWriter{header: make(http.Header), writer: writer}, req)
	}()
	return &ControlStream{ctx: ctx, cancel: cancel, reader: reader, scanner: scanner}, nil
}

// Next returns one JSON record, or an empty string after the stream ends.
func (s *ControlStream) Next() (string, error) {
	if s == nil || s.scanner == nil {
		return "", errors.New("control stream is not initialized")
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.ctx.Err() != nil {
		return "", nil
	}
	if s.scanner.Scan() {
		if s.ctx.Err() != nil {
			return "", nil
		}
		return s.scanner.Text(), nil
	}
	err := s.scanner.Err()
	if s.ctx.Err() != nil {
		err = nil
	}
	s.Close()
	return "", err
}

// Close cancels pending reads, including an idle or backpressured native handler.
func (s *ControlStream) Close() {
	if s != nil && s.cancel != nil {
		s.cancel()
		_ = s.reader.Close()
	}
}

type controlStreamWriter struct {
	header http.Header
	writer *io.PipeWriter
	status int
}

func (w *controlStreamWriter) Header() http.Header { return w.header }
func (w *controlStreamWriter) Flush()              {}
func (w *controlStreamWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *controlStreamWriter) Write(data []byte) (int, error) {
	if w.status >= 300 {
		err := controlStatusError(w.status, string(data))
		_ = w.writer.CloseWithError(err)
		return 0, err
	}
	return w.writer.Write(data)
}

func Proxies() (string, error) { return Control(http.MethodGet, "/proxies", "") }
func Rules() (string, error)   { return Control(http.MethodGet, "/rules", "") }
func Connections() (string, error) {
	body, err := Control(http.MethodGet, "/connections", "")
	if err != nil {
		return "", err
	}
	// Keep the SDK's historical empty-array shape.
	var snapshot map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &snapshot); err != nil {
		return "", err
	}
	if string(snapshot["connections"]) == "null" {
		snapshot["connections"] = json.RawMessage("[]")
	}
	return jsonText(snapshot)
}
func Traffic() (string, error) {
	_, release, err := beginControl()
	if err != nil {
		return "", err
	}
	defer release()
	s := route.TrafficSnapshot()
	return jsonText(map[string]int64{"up": s.Up, "down": s.Down, "uploadTotal": s.UpTotal, "downloadTotal": s.DownTotal})
}
func SelectProxy(group, proxy string) error {
	body, err := jsonText(map[string]string{"name": proxy})
	if err != nil {
		return err
	}
	_, err = Control(http.MethodPut, "/proxies/"+url.PathEscape(group), body)
	return err
}
func SetMode(mode string) error {
	_, release, err := beginControl()
	if err != nil {
		return err
	}
	defer release()
	// The general controller PATCH also reapplies listeners. This legacy
	// SDK operation intentionally changes only the upstream mode.
	var parsed tunnel.TunnelMode
	if err := parsed.UnmarshalText([]byte(mode)); err != nil {
		return err
	}
	tunnel.SetMode(parsed)
	return nil
}
func CloseConnection(id string) error {
	ctx, release, err := beginControl()
	if err != nil {
		return err
	}
	defer release()
	if statistic.DefaultManager.Get(id) == nil {
		return fmt.Errorf("connection %q not found", id)
	}
	_, err = dispatchControl(ctx, http.MethodDelete, "/connections/"+url.PathEscape(id), "")
	return err
}
