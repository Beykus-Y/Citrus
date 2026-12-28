package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/egress"
	"github.com/metacubex/mihomo/component/loopback"
	"github.com/metacubex/mihomo/component/nat"
	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/component/proxydialer"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/slowdown"
	"github.com/metacubex/mihomo/component/sniffer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
	P "github.com/metacubex/mihomo/constant/provider"
	icontext "github.com/metacubex/mihomo/context"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"golang.org/x/exp/slices"
)

const (
	queueCapacity  = 64  // chan capacity tcpQueue and udpQueue
	senderCapacity = 128 // chan capacity of PacketSender
)

var (
	status        = atomic.NewInt32Enum(Suspend)
	udpInit       sync.Once
	udpQueues     []chan queuedUDP
	natTable      = nat.New()
	rules         []C.Rule
	listeners     = make(map[string]C.InboundListener)
	subRules      map[string][]C.Rule
	proxies       = make(map[string]C.Proxy)
	providers     map[string]P.ProxyProvider
	ruleProviders map[string]P.RuleProvider
	configMux     sync.RWMutex

	// for compatibility, lazy init
	tcpQueue  chan C.ConnContext
	tcpInOnce sync.Once
	udpQueue  chan C.PacketAdapter
	udpInOnce sync.Once

	// Outbound Rule
	mode = atomic.NewInt32Enum(Rule)

	// default timeout for UDP session
	udpTimeout = 60 * time.Second

	findProcessMode = atomic.NewInt32Enum(process.FindProcessStrict)

	snifferDispatcher *sniffer.Dispatcher
	sniffingEnable    = false

	ruleUpdateCallback = utils.NewCallback[P.RuleProvider]()
)

type tunnel struct{}

var Tunnel = tunnel{}
var _ C.Tunnel = Tunnel
var _ P.Tunnel = Tunnel
var _ proxydialer.Tunnel = Tunnel

func (t tunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	connCtx := icontext.NewConnContext(conn, metadata)
	handleTCPConn(connCtx)
}

func initUDP() {
	numUDPWorkers := 4
	if num := runtime.GOMAXPROCS(0); num > numUDPWorkers {
		numUDPWorkers = num
	}

	udpQueues = make([]chan queuedUDP, numUDPWorkers)
	for i := 0; i < numUDPWorkers; i++ {
		queue := make(chan queuedUDP, queueCapacity)
		udpQueues[i] = queue
		go processUDP(queue)
	}
}

func (t tunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	handleUDPPacketForRun(packet, metadata, embeddedFlows.Load())
}

func handleUDPPacketForRun(packet C.UDPPacket, metadata *C.Metadata, run *embeddedFlowRun) {
	if run != nil && (run != embeddedFlows.Load() || run.context().Err() != nil || !isHandle(metadata.Type)) {
		packet.Drop()
		return
	}
	udpInit.Do(initUDP)
	packetAdapter := C.NewPacketAdapter(packet, metadata)
	key := packetAdapter.Key()

	hash := utils.MapHash(key)
	queueNo := uint(hash) % uint(len(udpQueues))

	select {
	case udpQueues[queueNo] <- (queuedUDP{packetAdapter, run}):
	default:
		packet.Drop()
	}
}

func (t tunnel) NatTable() C.NatTable {
	return natTable
}

func (t tunnel) Proxies() map[string]C.Proxy {
	return proxies
}

func (t tunnel) Providers() map[string]P.ProxyProvider {
	return providers
}

func (t tunnel) RuleProviders() map[string]P.RuleProvider {
	return ruleProviders
}

func (t tunnel) RuleUpdateCallback() *utils.Callback[P.RuleProvider] {
	return ruleUpdateCallback
}

func OnSuspend() {
	status.Store(Suspend)
}

func OnInnerLoading() {
	status.Store(Inner)
}

func OnRunning() {
	status.Store(Running)
}

func Status() TunnelStatus {
	return status.Load()
}

func SetSniffing(b bool) {
	if snifferDispatcher.Enable() {
		configMux.Lock()
		sniffingEnable = b
		configMux.Unlock()
	}
}

func IsSniffing() bool {
	return sniffingEnable
}

// TCPIn return fan-in queue
// Deprecated: using Tunnel instead
func TCPIn() chan<- C.ConnContext {
	tcpInOnce.Do(func() {
		tcpQueue = make(chan C.ConnContext, queueCapacity)
		go func() {
			for connCtx := range tcpQueue {
				go handleTCPConn(connCtx)
			}
		}()
	})
	return tcpQueue
}

// UDPIn return fan-in udp queue
// Deprecated: using Tunnel instead
func UDPIn() chan<- C.PacketAdapter {
	udpInOnce.Do(func() {
		udpQueue = make(chan C.PacketAdapter, queueCapacity)
		go func() {
			for packet := range udpQueue {
				Tunnel.HandleUDPPacket(packet, packet.Metadata())
			}
		}()
	})
	return udpQueue
}

// NatTable return nat table
func NatTable() C.NatTable {
	return natTable
}

// Rules return all rules
func Rules() []C.Rule {
	configMux.RLock()
	defer configMux.RUnlock()
	return rules
}

func Listeners() map[string]C.InboundListener {
	return listeners
}

// UpdateRules handle update rules
func UpdateRules(newRules []C.Rule, newSubRule map[string][]C.Rule, newRuleProviders map[string]P.RuleProvider) (oldRules []C.Rule, oldSubRule map[string][]C.Rule, oldRuleProviders map[string]P.RuleProvider) {
	configMux.Lock()
	oldRules = rules
	oldSubRule = subRules
	oldRuleProviders = ruleProviders
	rules = newRules
	ruleProviders = newRuleProviders
	subRules = newSubRule
	ruleGeneration++
	configMux.Unlock()
	return
}

// ErrRulesChanged is returned by ReplaceRules when the config was reloaded or
// the proxies were replaced after the snapshot the new rules were parsed against.
var ErrRulesChanged = errors.New("the config changed while the rules were parsed")

// ruleGeneration counts the replacements of everything the top level rules are
// resolved against (proxies, rule providers, sub-rules). Guarded by configMux.
var ruleGeneration uint64

// RuleSnapshot is a consistent view of what the top level rules resolve against.
// The maps are shared with the tunnel and must not be modified.
type RuleSnapshot struct {
	Proxies       map[string]C.Proxy
	Providers     map[string]P.ProxyProvider
	RuleProviders map[string]P.RuleProvider
	SubRules      map[string][]C.Rule

	generation uint64
}

// SnapshotRules returns the proxies, providers, rule providers and sub-rules,
// read together under the config lock.
func SnapshotRules() RuleSnapshot {
	configMux.RLock()
	defer configMux.RUnlock()
	return RuleSnapshot{
		Proxies:       proxies,
		Providers:     providers,
		RuleProviders: ruleProviders,
		SubRules:      subRules,
		generation:    ruleGeneration,
	}
}

// ReplaceRules swaps the top level rules for newRules, parsed against snap.
// Sub-rules and rule providers are kept. If the config changed since snap was
// taken, nothing is replaced and ErrRulesChanged is returned.
func ReplaceRules(snap RuleSnapshot, newRules []C.Rule) error {
	configMux.Lock()
	defer configMux.Unlock()
	if snap.generation != ruleGeneration {
		return ErrRulesChanged
	}
	rules = newRules
	return nil
}

// Proxies return all proxies
func Proxies() map[string]C.Proxy {
	return proxies
}

// Providers return all compatible providers
func Providers() map[string]P.ProxyProvider {
	return providers
}

// RuleProviders return all loaded rule providers
func RuleProviders() map[string]P.RuleProvider {
	return ruleProviders
}

// UpdateProxies handle update proxies
func UpdateProxies(newProxies map[string]C.Proxy, newProviders map[string]P.ProxyProvider) (oldProxies map[string]C.Proxy, oldProviders map[string]P.ProxyProvider) {
	configMux.Lock()
	oldProxies = proxies
	oldProviders = providers
	proxies = newProxies
	providers = newProviders
	ruleGeneration++
	configMux.Unlock()
	return
}

func UpdateListeners(newListeners map[string]C.InboundListener) {
	configMux.Lock()
	defer configMux.Unlock()
	listeners = newListeners
}

func UpdateSniffer(dispatcher *sniffer.Dispatcher) {
	configMux.Lock()
	snifferDispatcher = dispatcher
	sniffingEnable = dispatcher.Enable()
	configMux.Unlock()
}

// Mode return current mode
func Mode() TunnelMode {
	return mode.Load()
}

// SetMode change the mode of tunnel
func SetMode(m TunnelMode) {
	mode.Store(m)
}

func FindProcessMode() process.FindProcessMode {
	return findProcessMode.Load()
}

// SetFindProcessMode replace SetAlwaysFindProcess
// always find process info if legacyAlways = true or mode.Always() = true, may be increase many memory
func SetFindProcessMode(mode process.FindProcessMode) {
	findProcessMode.Store(mode)
}

func isHandle(t C.Type) bool {
	status := status.Load()
	return status == Running || (status == Inner && t == C.INNER)
}

func fixMetadata(metadata *C.Metadata) {
	// first unmap dstIP
	metadata.DstIP = metadata.DstIP.Unmap()
	metadata.Host = C.NormalizeHost(metadata.Host)
	// handle IP string on host
	if ip, err := netip.ParseAddr(metadata.Host); err == nil {
		metadata.DstIP = ip.Unmap()
		metadata.Host = ""
	}
	// an IPv6 zone names an interface of this host, which the user of a
	// server inbound has no business naming: dropped, so the guard, the
	// loopback detector, the NAT table and the statistics see one spelling
	// of the address
	if metadata.DstIP.Zone() != "" && (egress.IsServerInbound(metadata.Type) || metadata.EgressGuard == C.EgressGuardOn) {
		metadata.DstIP = metadata.DstIP.WithZone("")
	}
}

func needLookupIP(metadata *C.Metadata) bool {
	return resolver.MappingEnabled() && metadata.Host == "" && metadata.DstIP.IsValid()
}

func preHandleMetadata(metadata *C.Metadata) error {
	// preprocess enhanced-mode metadata
	if needLookupIP(metadata) {
		host, exist := resolver.FindHostByIP(metadata.DstIP)
		if exist {
			// the mapping keeps the query name as the client spelled it
			host = C.NormalizeHost(host)
			metadata.Host = host
			metadata.DNSMode = C.DNSMapping
			if resolver.IsFakeIP(metadata.DstIP) {
				// only clear dstIP if it is confirmed to be a fake IP
				metadata.DstIP = netip.Addr{}
				metadata.DNSMode = C.DNSFakeIP
			} else if node, ok := resolver.DefaultHosts.Search(host, false); ok {
				// redir-host should lookup the hosts
				metadata.DstIP, _ = node.RandIP()
			} else if node != nil && node.IsDomain {
				metadata.Host = node.Domain
			}
		} else if resolver.IsFakeIP(metadata.DstIP) {
			return fmt.Errorf("fake DNS record %s missing", metadata.DstIP)
		}
	} else if node, ok := resolver.DefaultHosts.Search(metadata.Host, true); ok {
		// try use domain mapping
		metadata.Host = node.Domain
	}

	return nil
}

// findProcessName is replaced in tests
var findProcessName = process.FindProcessName

// resolveMetadata finds the proxy for metadata. ctx only bounds the lookup of
// the host an IP rule asks for.
func resolveMetadata(ctx context.Context, metadata *C.Metadata) (proxy C.Proxy, rule C.Rule, err error) {
	if metadata.SpecialProxy != "" {
		var exist bool
		proxy, exist = proxies[metadata.SpecialProxy]
		if !exist {
			err = fmt.Errorf("proxy %s not found", metadata.SpecialProxy)
		}
		return
	}
	var (
		resolved bool
		// a process already on the metadata was found for this socket before
		attemptProcessLookup = metadata.Type != C.INNER && metadata.Process == "" && metadata.ProcessPath == ""
	)

	if node, ok := resolver.DefaultHosts.Search(metadata.Host, false); ok {
		metadata.DstIP, _ = node.RandIP()
		resolved = true
	}

	helper := C.RuleMatchHelper{
		ResolveIP: func() {
			if !resolved && metadata.Host != "" && !metadata.Resolved() {
				ctx, cancel := context.WithTimeout(ctx, resolver.DefaultDNSTimeout)
				defer cancel()
				ip, err := resolver.ResolveIP(ctx, metadata.Host)
				if err != nil {
					log.Debugln("[DNS] resolve %s error: %s", metadata.Host, err.Error())
				} else {
					log.Debugln("[DNS] %s --> %s", metadata.Host, ip.String())
					metadata.DstIP = ip
					metadata.DstIPChecked = true
				}
				resolved = true
			}
		},
		FindProcess: func() {
			if attemptProcessLookup {
				attemptProcessLookup = false
				if !features.CMFA {
					// normal check for process
					uid, path, err := findProcessName(metadata.NetWork.String(), metadata.SrcIP, int(metadata.SrcPort))
					if err != nil {
						log.Debugln("[Process] find process error for %s: %v", metadata.String(), err)
					} else {
						metadata.Process = filepath.Base(path)
						metadata.ProcessPath = path
						metadata.Uid = uid

						if pkg, err := process.FindPackageName(metadata); err == nil { // for android (not CMFA) package names
							metadata.Process = pkg
						}
					}
				} else {
					// check package names
					pkg, err := process.FindPackageName(metadata)
					if err != nil {
						log.Debugln("[Process] find process error for %s: %v", metadata.String(), err)
					} else {
						metadata.Process = pkg
					}
				}
			}
		},
		CheckPassRule: func(adapterName string) bool {
			adapter, ok := proxies[adapterName]
			if !ok {
				return false
			}
			for a := adapter; a != nil; a = a.Unwrap(metadata, false) {
				if a.Type() == C.PassRule {
					return true
				}
			}
			return false
		},
	}

	switch FindProcessMode() {
	case process.FindProcessAlways:
		helper.FindProcess()
		helper.FindProcess = nil
	case process.FindProcessOff:
		helper.FindProcess = nil
	}

	switch mode.Load() {
	case Direct:
		proxy = proxies["DIRECT"]
	case Global:
		proxy = proxies["GLOBAL"]
	// Rule
	default:
		proxy, rule, err = match(metadata, helper)
	}
	if err == nil && proxy == nil {
		err = errors.New("route has no available outbound proxy")
	}
	return
}

type queuedUDP struct {
	packet C.PacketAdapter
	run    *embeddedFlowRun // captured on ingress, never resolved again on dequeue
}

// processUDP starts a loop to handle udp packet
func processUDP(queue chan queuedUDP) {
	for item := range queue {
		handleUDPConn(item.packet, item.run)
	}
}

func handleUDPConn(packet C.PacketAdapter, embedded *embeddedFlowRun) {
	if embedded != embeddedFlows.Load() || !isHandle(packet.Metadata().Type) {
		packet.Drop()
		return
	}

	finish, ok := embedded.acquire(nil)
	if !ok {
		packet.Drop()
		return
	}
	defer finish()
	metadata := packet.Metadata()
	if !metadata.Valid() {
		packet.Drop()
		log.Warnln("[Metadata] not valid: %#v", metadata)
		return
	}
	fixMetadata(metadata) // fix some metadata not set via metadata.SetRemoteAddr or metadata.SetRemoteAddress

	if err := preHandleMetadata(metadata.Clone()); err != nil { // precheck without modify metadata
		packet.Drop()
		log.Debugln("[Metadata PreHandle] error: %s", err)
		return
	}

	key := packet.Key()
	var session *udpSession
	sender, loaded := natTable.GetOrCreate(key, func() C.PacketSender {
		session = newUDPSession(metadata, embedded)
		sender := newPacketSender()
		if sniffingEnable && snifferDispatcher.Enable() {
			return session.wrap(snifferDispatcher.UDPSniff(packet, sender, newProtocolVerdict()))
		}
		return session.wrap(sender)
	})
	if !loaded {
		if !session.open(key) {
			sender.Close()
			natTable.DeleteSender(key, sender, nil)
			packet.Drop()
			return
		}
		dial := func() (C.PacketConn, C.WriteBackProxy, error) {
			// TUN sessions inherit the embedded generation and add their own
			// eviction cancellation. Other inbounds still inherit the generation.
			sessionCtx := embedded.context()
			if session != nil {
				sessionCtx = session.context()
			}
			if err := sessionCtx.Err(); err != nil {
				return nil, nil, err
			}
			originMetadata := metadata  // save origin metadata
			metadata = metadata.Clone() // don't modify PacketAdapter's metadata

			if err := sender.DoSniff(metadata); err != nil {
				log.Warnln("[UDP] DoSniff error: %s", err.Error())
				return nil, nil, err
			}
			if sessionCtx.Err() != nil {
				return nil, nil, errUDPSessionClosed
			}

			_ = preHandleMetadata(metadata) // error was pre-checked

			proxy, rule, err := resolveMetadata(sessionCtx, metadata)
			if err != nil {
				log.Warnln("[UDP] Parse metadata failed: %s", err.Error())
				return nil, nil, err
			}

			// the user's limits are checked before the outbound is dialed
			admission, err := statistic.DefaultManager.Admit(metadata)
			if err != nil {
				logRejected(metadata, err)
				return nil, nil, err
			}

			dialMetadata := metadata.Pure()
			ctx, cancel := context.WithTimeout(sessionCtx, C.DefaultUDPTimeout)
			defer cancel()
			failed, dialStart := failedHistory()
			rawPc, err := retry(ctx, func(ctx context.Context) (C.PacketConn, error) {
				return proxy.ListenPacketContext(ctx, dialMetadata)
			}, func(err error) {
				if sessionCtx.Err() == nil { // not a dial the session limit gave up
					logMetadataErr(metadata, rule, proxy, err)
				}
			})
			if err != nil {
				admission.Release()
				// a session the limit closed while it was dialed did not fail
				if failed != nil && sessionCtx.Err() == nil {
					failed.Add(metadata, rule, proxy, err, dialStart)
				}
				return nil, nil, err
			}
			logMetadata(metadata, rule, rawPc)

			var pc C.PacketConn
			if !embedded.admitTracker(func() {
				pc = statistic.NewUDPTrackerAdmitted(rawPc, statistic.DefaultManager, metadata, rule, 0, 0, admission)
			}) {
				_ = rawPc.Close()
				admission.Release()
				return nil, nil, context.Canceled
			}
			if !session.attach(pc, metadata) {
				_ = pc.Close()
				return nil, nil, errUDPSessionClosed
			}

			sender.AddMapping(originMetadata, dialMetadata)
			oAddrPort := dialMetadata.AddrPort()
			writeBackProxy := nat.NewWriteBackProxy(packet)

			embedded.child()
			go func() {
				defer embedded.childDone()
				handleUDPToLocal(writeBackProxy, pc, sender, key, oAddrPort, session)
			}()
			return pc, writeBackProxy, nil
		}

		embedded.child()
		go func() {
			defer embedded.childDone()
			if err := session.wait(); err != nil {
				sender.Close()
				natTable.DeleteSender(key, sender, nil)
				return
			}
			defer session.release()
			pc, proxy, err := dial()
			if err != nil {
				sender.Close()
				natTable.DeleteSender(key, sender, nil)
				return
			}
			sender.Process(session.countSends(pc), proxy)
		}()
	}
	sender.Send(packet) // nonblocking
}

// newProtocolVerdict returns the protocolVerdict of one UDP session. All its
// packets come from one socket, so the process found for the first re-matched
// destination is reused for the rest: a swarm opens hundreds of destinations a
// second, and every lookup scans the system's socket table on the UDP worker.
func newProtocolVerdict() func(metadata *C.Metadata) bool {
	var (
		mu    sync.Mutex
		known *C.Metadata // holds the process fields once a lookup found them
	)
	return func(metadata *C.Metadata) bool {
		mu.Lock()
		defer mu.Unlock()
		if known != nil {
			metadata.Process, metadata.ProcessPath, metadata.Uid = known.Process, known.ProcessPath, known.Uid
		}
		drop := protocolVerdict(metadata)
		if known == nil && (metadata.Process != "" || metadata.ProcessPath != "") {
			known = &C.Metadata{Process: metadata.Process, ProcessPath: metadata.ProcessPath, Uid: metadata.Uid}
		}
		return drop
	}
}

// protocolVerdict matches the metadata of a packet in an established UDP
// session again, after a protocol sniffer recognised the session later than
// its first packet. The session's outbound cannot change any more, so the only
// decision that can be honoured is a REJECT: the packet is dropped.
func protocolVerdict(metadata *C.Metadata) bool {
	_ = preHandleMetadata(metadata) // error was pre-checked
	proxy, rule, err := resolveMetadata(context.Background(), metadata)
	if err != nil || proxy == nil {
		return false
	}
	for adapter := C.ProxyAdapter(proxy); adapter != nil; adapter = adapter.Unwrap(metadata, false) {
		switch adapter.Type() {
		case C.Reject, C.RejectDrop:
			ruleName := "no rule"
			if rule != nil {
				ruleName = fmt.Sprintf("%s(%s)", rule.RuleType().String(), rule.Payload())
			}
			log.Infoln("[UDP] %s --> %s sniffed as %s, match %s using %s, dropped",
				metadata.SourceDetail(), metadata.LogAddress(), metadata.SniffProtocol, ruleName, proxy.Name())
			return true
		}
	}
	return false
}

func handleTCPConn(connCtx C.ConnContext) {
	embedded := embeddedFlows.Load()
	if !isHandle(connCtx.Metadata().Type) {
		_ = connCtx.Conn().Close()
		return
	}

	finish, ok := embedded.acquire(connCtx.Conn())
	if !ok {
		_ = connCtx.Conn().Close()
		return
	}
	defer finish()
	defer connCtx.Conn().Close()

	remoteConn, cancel := dialTCPConn(connCtx, embedded)
	if remoteConn == nil {
		return
	}
	defer cancel()
	defer func(remoteConn C.Conn) {
		_ = remoteConn.Close()
	}(remoteConn)
	handleSocket(connCtx.Conn(), remoteConn)
}

// dialTCPConn does everything handleTCPConn does before the relay: sniffing,
// the rules, the user limits and the dial. It returns the tracked remote conn
// and the cancel func of the connect context, or a nil conn when the
// connection ends here.
//
// It is a function of its own so that its frame (about 1 KiB) is not on the
// stack while the relay waits: a relay goroutine spends its life blocked in a
// read at the bottom of the stack, and the runtime shrinks a stack at GC only
// when it uses less than a quarter of it. Every byte of frames above that
// read counts towards keeping an idle connection's goroutine at 16 KiB
// instead of 8 KiB.
//
//go:noinline
func dialTCPConn(connCtx C.ConnContext, embedded *embeddedFlowRun) (C.Conn, context.CancelFunc) {
	metadata := connCtx.Metadata()
	if !metadata.Valid() {
		log.Warnln("[Metadata] not valid: %#v", metadata)
		return nil, nil
	}
	fixMetadata(metadata) // fix some metadata not set via metadata.SetRemoteAddr or metadata.SetRemoteAddress

	preHandleFailed := false
	if err := preHandleMetadata(metadata); err != nil {
		log.Debugln("[Metadata PreHandle] error: %s", err)
		preHandleFailed = true
	}

	conn := connCtx.Conn()
	conn.ResetPeeked() // reset before sniffer
	if sniffingEnable && snifferDispatcher.Enable() {
		// Try to sniff a domain when `preHandleMetadata` failed, this is usually
		// caused by a "Fake DNS record missing" error when enhanced-mode is fake-ip.
		if snifferDispatcher.TCPSniff(conn, metadata) {
			// we now have a domain name
			preHandleFailed = false
		}
	}

	// If both trials have failed, we can do nothing but give up
	if preHandleFailed {
		log.Debugln("[Metadata PreHandle] failed to sniff a domain for connection %s --> %s, give up",
			metadata.SourceDetail(), metadata.LogAddress())
		return nil, nil
	}

	proxy, rule, err := resolveMetadata(embedded.context(), metadata)
	if err != nil {
		log.Warnln("[Metadata] parse failed: %s", err.Error())
		return nil, nil
	}

	// While the outbound dials, wait for the client's first bytes, so that a
	// connection with a lazy handshake can send them along with it. The
	// outbounds that never have one skip it: a goroutine, a buffer and three
	// deadline changes per connection.
	peekMutex := sync.Mutex{}
	peeking := !conn.Peeked() && mayNeedHandshake(proxy, metadata)
	if peeking {
		peekMutex.Lock()
		go func() {
			defer peekMutex.Unlock()
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = conn.Peek(1)
			_ = conn.SetReadDeadline(time.Time{})
		}()
	}

	// the user's limits are checked before the outbound is dialed
	admission, err := statistic.DefaultManager.Admit(metadata)
	if err != nil {
		logRejected(metadata, err)
		return nil, nil
	}
	tracked := false
	defer func() {
		if !tracked {
			admission.Release()
		}
	}()

	dialMetadata := metadata
	if len(metadata.Host) > 0 {
		if node, ok := resolver.DefaultHosts.Search(metadata.Host, false); ok {
			if dstIp, _ := node.RandIP(); !resolver.IsFakeIP(dstIp) {
				dialMetadata.DstIP = dstIp
				dialMetadata.DNSMode = C.DNSHosts
				dialMetadata = dialMetadata.Pure()
			}
		}
	}

	var peekBytes []byte
	var peekLen int

	ctx, cancel := tcpConnectContext(embedded.context())
	failed, dialStart := failedHistory()
	remoteConn, err := retry(ctx, func(ctx context.Context) (remoteConn C.Conn, err error) {
		remoteConn, err = proxy.DialContext(ctx, dialMetadata)
		if err != nil {
			return
		}

		if N.NeedHandshake(remoteConn) {
			defer func() {
				if err != nil {
					_ = remoteConn.Close()
					for _, chain := range remoteConn.Chains() {
						if chain == "REJECT" {
							err = nil
							return
						}
					}
					err = &C.ConnError{Chains: remoteConn.Chains(), ProviderChains: remoteConn.ProviderChains(), Err: err}
					remoteConn = nil
				}
			}()
			peekMutex.Lock()
			defer peekMutex.Unlock()
			peekBytes, _ = conn.Peek(conn.Buffered())
			_, err = remoteConn.Write(peekBytes)
			if err != nil {
				return
			}
			if peekLen = len(peekBytes); peekLen > 0 {
				_, _ = conn.Discard(peekLen)
			}
		}
		return
	}, func(err error) {
		logMetadataErr(metadata, rule, proxy, err)
	})
	if err != nil {
		cancel()
		if failed != nil {
			failed.Add(metadata, rule, proxy, err, dialStart)
		}
		return nil, nil
	}
	logMetadata(metadata, rule, remoteConn)

	if !embedded.admitTracker(func() {
		remoteConn = statistic.NewTCPTrackerAdmitted(remoteConn, statistic.DefaultManager, metadata, rule, int64(peekLen), 0, admission)
		tracked = true
	}) {
		_ = remoteConn.Close()
		cancel()
		return nil, nil
	}

	if peeking {
		_ = conn.SetReadDeadline(time.Now()) // stop unfinished peek
		peekMutex.Lock()                     // the peek is over
		peekMutex.Unlock()
		_ = conn.SetReadDeadline(time.Time{}) // reset
	}
	return remoteConn, cancel
}

// mayNeedHandshake reports whether the outbound proxy picks for metadata may
// return a connection with a lazy handshake (N.NeedHandshake), which sends the
// client's first bytes with it. DIRECT, desync and the rejecting outbounds
// never do.
// A group is followed to the proxy it picks now; should it pick another one
// for the dial, the first bytes just go after the handshake.
func mayNeedHandshake(proxy C.Proxy, metadata *C.Metadata) bool {
	for adapter := proxy; adapter != nil; adapter = adapter.Unwrap(metadata, false) {
		switch adapter.Type() {
		case C.Direct, C.Desync, C.Compatible, C.Reject, C.RejectDrop:
			return false
		}
	}
	return true
}

// logRejected logs a connection refused by the limits of its user, at most
// once a second per user; every rejection is counted in /traffic/users.
func logRejected(metadata *C.Metadata, err error) {
	var limitErr *statistic.LimitError
	if !errors.As(err, &limitErr) {
		log.Infoln("[%s] %s --> %s rejected: %s", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.LogAddress(), err)
		return
	}
	if limitErr.Quiet {
		return
	}
	suppressed := ""
	if limitErr.Suppressed > 0 {
		suppressed = fmt.Sprintf(" (and %d more since the last line)", limitErr.Suppressed)
	}
	log.Infoln("[%s] %s --> %s rejected by the user limits: %s%s", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.LogAddress(), limitErr.Detail, suppressed)
}

// failedHistory returns the history of failed connections and the time now, or
// nil when it is off.
func failedHistory() (*statistic.FailedHistory, time.Time) {
	h := statistic.Failed()
	if h == nil {
		return nil, time.Time{}
	}
	return h, time.Now()
}

func logMetadataErr(metadata *C.Metadata, rule C.Rule, proxy C.ProxyAdapter, err error) {
	if rule == nil {
		log.Warnln("[%s] dial %s %s --> %s error: %s", strings.ToUpper(metadata.NetWork.String()), proxy.Name(), metadata.SourceDetail(), metadata.LogAddress(), err.Error())
	} else {
		log.Warnln("[%s] dial %s (match %s/%s) %s --> %s error: %s", strings.ToUpper(metadata.NetWork.String()), proxy.Name(), rule.RuleType().String(), rule.Payload(), metadata.SourceDetail(), metadata.LogAddress(), err.Error())
	}
}

func logMetadata(metadata *C.Metadata, rule C.Rule, remoteConn C.Connection) {
	if !log.Enabled(log.INFO) {
		return // the arguments are not cheap: skip them when nobody gets the line
	}
	switch {
	case metadata.SpecialProxy != "":
		log.Infoln("[%s] %s --> %s using %s", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.LogAddress(), remoteConn.Chains().String())
	case rule != nil:
		if rule.Payload() != "" {
			log.Infoln("[%s] %s --> %s match %s using %s", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.LogAddress(), fmt.Sprintf("%s(%s)", rule.RuleType().String(), rule.Payload()), remoteConn.Chains().String())
		} else {
			log.Infoln("[%s] %s --> %s match %s using %s", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.LogAddress(), rule.RuleType().String(), remoteConn.Chains().String())
		}
	case mode.Load() == Global:
		log.Infoln("[%s] %s --> %s using GLOBAL", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.LogAddress())
	case mode.Load() == Direct:
		log.Infoln("[%s] %s --> %s using DIRECT", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.LogAddress())
	default:
		log.Infoln("[%s] %s --> %s doesn't match any rule using %s", strings.ToUpper(metadata.NetWork.String()), metadata.SourceDetail(), metadata.LogAddress(), remoteConn.Chains().String())
	}
}

func match(metadata *C.Metadata, helper C.RuleMatchHelper) (C.Proxy, C.Rule, error) {
	proxy, rule, _, err := matchRoute(metadata, helper, "")
	return proxy, rule, err
}

// matchRoute is the rule matching of match. With skip set, a rule whose proxy
// chain goes through the proxy named skip is passed over as if that proxy were
// on PASS, and reached tells whether such a rule matched before the route was
// decided (profile.go).
func matchRoute(metadata *C.Metadata, helper C.RuleMatchHelper, skip string) (C.Proxy, C.Rule, bool, error) {
	// Take a snapshot and walk it unlocked. Rule matching may resolve the
	// host, and with respect-rules the DNS dial calls back into match; a
	// read lock held across that would wait behind any queued writer
	// (UpdateRules, ReplaceRules, ...) that is itself waiting for this
	// reader, stalling every new connection until the DNS timeout.
	configMux.RLock()
	curRules, curSubRules, curProxies := rules, subRules, proxies
	configMux.RUnlock()

	var rematchChain []string
	reached := false
	for {
		var rematchProxy C.Proxy
		var rematchRule C.Rule
	GetRules:
		for _, rule := range getRules(metadata, curRules, curSubRules) {
			if matched, ada := rule.Match(metadata, helper); matched {
				adapter, ok := curProxies[ada]
				if !ok {
					continue
				}

				// parse multi-layer nesting
				for adapter := adapter; adapter != nil; adapter = adapter.Unwrap(metadata, false) {
					if skip != "" && adapter.Name() == skip {
						reached = true
						continue GetRules
					}
					if adapter.Type() == C.Pass {
						log.Debugln("%s match Pass rule", adapter.Name())
						continue GetRules
					}
					if adapter.Type() == C.Rematch {
						log.Debugln("%s match Rematch rule", adapter.Name())
						rematchProxy = adapter
						rematchRule = rule
						break GetRules
					}
				}

				if metadata.NetWork == C.UDP && !adapter.SupportUDP() {
					log.Debugln("%s UDP is not supported", adapter.Name())
					continue
				}

				return adapter, rule, reached, nil
			}
		}
		if rematchProxy != nil {
			if slices.Contains(rematchChain, rematchProxy.Name()) {
				log.Warnln("[Rule] rematch cycle detected on %s", rematchProxy.Name())
				return rematchProxy, rematchRule, reached, nil
			}
			rematchChain = append(rematchChain, rematchProxy.Name())
			conn, err := rematchProxy.DialContext(context.Background(), metadata) // not a real connection, just for metadata update
			if conn != nil {
				_ = conn.Close()
			}
			if err != nil {
				log.Warnln("[Rule] rematch proxy %s failed to update metadata: %s", rematchProxy.Name(), err)
				return rematchProxy, rematchRule, reached, nil
			}
			log.Debugln("[Rule] rematch proxy %s update metadata to rematch-name=%q sub-rule=%q", rematchProxy.Name(), metadata.InName, metadata.SpecialRules)
			continue
		}
		return curProxies["DIRECT"], nil, reached, nil
	}
}

func getRules(metadata *C.Metadata, rules []C.Rule, subRules map[string][]C.Rule) []C.Rule {
	if sr, ok := subRules[metadata.SpecialRules]; ok {
		log.Debugln("[Rule] use %s rules", metadata.SpecialRules)
		return sr
	} else {
		log.Debugln("[Rule] use default rules")
		return rules
	}
}

func shouldStopRetry(err error) bool {
	if isLocalResourceExhaustion(err) {
		return true
	}
	if errors.Is(err, resolver.ErrIPNotFound) {
		return true
	}
	if errors.Is(err, resolver.ErrIPVersion) {
		return true
	}
	if errors.Is(err, resolver.ErrIPv6Disabled) {
		return true
	}
	if errors.Is(err, loopback.ErrReject) {
		return true
	}
	if errors.Is(err, egress.ErrBlocked) {
		return true
	}
	return false
}

func retry[T any](ctx context.Context, ft func(context.Context) (T, error), fe func(err error)) (t T, err error) {
	s := slowdown.New()
	for i := 0; i < 10; i++ {
		if err = ctx.Err(); err != nil {
			return
		}
		t, err = ft(ctx)
		if err != nil {
			if fe != nil {
				fe(err)
			}
			if shouldStopRetry(err) {
				return
			}
			if s.Wait(ctx) == nil {
				continue
			} else {
				return
			}
		} else {
			break
		}
	}
	return
}
