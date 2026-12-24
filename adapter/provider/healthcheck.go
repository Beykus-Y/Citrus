package provider

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/regexp2x"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/sync/errgroup"
)

type HealthCheckOption struct {
	URL      string
	Interval uint
}

type extraOption struct {
	expectedStatus utils.IntRanges[uint16]
	filters        map[string]struct{}
}

type HealthCheck struct {
	ctx            context.Context
	ctxCancel      context.CancelFunc
	url            string
	extra          map[string]*extraOption
	mu             sync.Mutex
	proxies        []C.Proxy
	interval       time.Duration
	lazy           bool
	expectedStatus utils.IntRanges[uint16]
	lastTouch      atomic.TypedValue[time.Time]
	singleDo       *singledo.Single[struct{}]
	timeout        time.Duration
	checker        Checker
	transfers      map[string]adapter.TransferTest // by URL, guarded by mu
}

// Checker runs a health check in place of the test of every proxy, for a
// group whose members are not independent (a chain). It gets the default URL,
// expected status and timeout of the health check.
type Checker func(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16], timeout time.Duration)

// SetChecker makes the health check run fn instead of testing every proxy.
func (hc *HealthCheck) SetChecker(fn Checker) {
	hc.checker = fn
}

func (hc *HealthCheck) process() {
	ticker := time.NewTicker(hc.interval)
	go hc.check()
	for {
		select {
		case <-ticker.C:
			lastTouch := hc.lastTouch.Load()
			since := time.Since(lastTouch)
			if !hc.lazy || since < hc.interval {
				hc.check()
			} else {
				log.Debugln("Skip once health check because we are lazy")
			}
		case <-hc.ctx.Done():
			ticker.Stop()
			return
		}
	}
}

func (hc *HealthCheck) setProxies(proxies []C.Proxy) {
	hc.mu.Lock()
	for url, test := range hc.transfers {
		setTransferTest(proxies, url, test)
	}
	hc.mu.Unlock()
	hc.proxies = proxies
}

// SetTransferTest makes the checks of url also read a body through every
// proxy, the ones a later provider update brings included.
func (hc *HealthCheck) SetTransferTest(url string, test adapter.TransferTest) {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	if hc.transfers == nil {
		hc.transfers = make(map[string]adapter.TransferTest)
	}
	if hc.transfers[url].MinBytes < test.MinBytes {
		hc.transfers[url] = test
	}
	setTransferTest(hc.proxies, url, test)
}

func setTransferTest(proxies []C.Proxy, url string, test adapter.TransferTest) {
	for _, p := range proxies {
		if p, ok := p.(interface {
			SetTransferTest(url string, test adapter.TransferTest)
		}); ok {
			p.SetTransferTest(url, test)
		}
	}
}

// URLTest tests p with url for a health check. timeout is the time p itself
// gets, see adapter.Proxy.URLTestTimeout.
func URLTest(ctx context.Context, p C.Proxy, timeout time.Duration, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error) {
	if p, ok := p.(interface {
		URLTestTimeout(ctx context.Context, timeout time.Duration, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error)
	}); ok {
		return p.URLTestTimeout(ctx, timeout, url, expectedStatus)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return p.URLTest(ctx, url, expectedStatus)
}

func (hc *HealthCheck) registerHealthCheckTask(url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint) {
	url = strings.TrimSpace(url)
	if len(url) == 0 || url == hc.url {
		log.Debugln("ignore invalid health check url: %s", redactURLForLog(url))
		return
	}

	hc.mu.Lock()
	defer hc.mu.Unlock()

	// if the provider has not set up health checks, then modify it to be the same as the group's interval
	if hc.interval == 0 {
		hc.interval = time.Duration(interval) * time.Second
	}

	if hc.extra == nil {
		hc.extra = make(map[string]*extraOption)
	}

	// prioritize the use of previously registered configurations, especially those from provider
	if _, ok := hc.extra[url]; ok {
		// provider default health check does not set filter
		if url != hc.url && len(filter) != 0 {
			splitAndAddFiltersToExtra(filter, hc.extra[url])
		}

		log.Debugln("health check url: %s exists", redactURLForLog(url))
		return
	}

	option := &extraOption{filters: map[string]struct{}{}, expectedStatus: expectedStatus}
	splitAndAddFiltersToExtra(filter, option)
	hc.extra[url] = option
}

func splitAndAddFiltersToExtra(filter string, option *extraOption) {
	filter = strings.TrimSpace(filter)
	if len(filter) != 0 {
		for _, regex := range strings.Split(filter, "`") {
			regex = strings.TrimSpace(regex)
			if len(regex) != 0 {
				option.filters[regex] = struct{}{}
			}
		}
	}
}

func (hc *HealthCheck) auto() bool {
	return hc.interval != 0
}

func (hc *HealthCheck) touch() {
	hc.lastTouch.Store(time.Now())
}

func (hc *HealthCheck) check() {
	if len(hc.proxies) == 0 {
		return
	}

	_, _, _ = hc.singleDo.Do(func() (struct{}, error) {
		id := utils.NewUUIDV4().String()
		log.Debugln("Start New Health Checking {%s}", id)
		if hc.checker != nil {
			hc.checker(hc.ctx, hc.url, hc.expectedStatus, hc.timeout)
			log.Debugln("Finish A Health Checking {%s}", id)
			return struct{}{}, nil
		}
		b := new(errgroup.Group)
		b.SetLimit(10)

		// execute default health check
		option := &extraOption{filters: nil, expectedStatus: hc.expectedStatus}
		hc.execute(b, hc.url, id, option)

		// execute extra health check
		if len(hc.extra) != 0 {
			for url, option := range hc.extra {
				hc.execute(b, url, id, option)
			}
		}
		_ = b.Wait()
		log.Debugln("Finish A Health Checking {%s}", id)
		return struct{}{}, nil
	})
}

func (hc *HealthCheck) execute(b *errgroup.Group, url, uid string, option *extraOption) {
	url = strings.TrimSpace(url)
	if len(url) == 0 {
		log.Debugln("Health Check has been skipped due to testUrl is empty, {%s}", uid)
		return
	}

	var filterReg *regexp2.Regexp
	var expectedStatus utils.IntRanges[uint16]
	if option != nil {
		expectedStatus = option.expectedStatus
		if len(option.filters) != 0 {
			filters := make([]string, 0, len(option.filters))
			for filter := range option.filters {
				filters = append(filters, filter)
			}

			filterReg = regexp2x.MustCompile(strings.Join(filters, "|"), regexp2.None)
		}
	}

	logURL := redactURLForLog(url)
	for _, proxy := range hc.proxies {
		// skip proxies that do not require health check
		if filterReg != nil {
			if !regexp2x.MatchString(filterReg, proxy.Name()) {
				continue
			}
		}

		p := proxy
		b.Go(func() error {
			log.Debugln("Health Checking, proxy: %s, url: %s, id: {%s}", p.Name(), logURL, uid)
			_, _ = URLTest(hc.ctx, p, hc.timeout, url, expectedStatus)
			log.Debugln("Health Checked, proxy: %s, url: %s, alive: %t, delay: %d ms uid: {%s}", p.Name(), logURL, p.AliveForTestUrl(url), p.LastDelayForTestUrl(url), uid)
			return nil
		})
	}
}

func (hc *HealthCheck) close() {
	hc.ctxCancel()
}

func NewHealthCheck(proxies []C.Proxy, url string, timeout uint, interval uint, lazy bool, expectedStatus utils.IntRanges[uint16]) *HealthCheck {
	if url == "" {
		expectedStatus = nil
		interval = 0
	}
	if timeout == 0 {
		timeout = 5000
	}
	ctx, cancel := context.WithCancel(context.Background())

	return &HealthCheck{
		ctx:            ctx,
		ctxCancel:      cancel,
		proxies:        proxies,
		url:            url,
		timeout:        time.Duration(timeout) * time.Millisecond,
		extra:          map[string]*extraOption{},
		interval:       time.Duration(interval) * time.Second,
		lazy:           lazy,
		expectedStatus: expectedStatus,
		singleDo:       singledo.NewSingle[struct{}](time.Second),
	}
}

// redactURLForLog hides the secrets a health-check URL may carry before it is
// logged or projected through the controller API. The URL used for the check
// itself is not touched.
func redactURLForLog(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<unparsable url>"
	}
	if u.RawQuery != "" {
		parts := strings.Split(u.RawQuery, "&")
		for i, part := range parts {
			if key, _, ok := strings.Cut(part, "="); ok {
				parts[i] = key + "=xxxxx"
			}
		}
		u.RawQuery = strings.Join(parts, "&")
	}
	return u.Redacted()
}
