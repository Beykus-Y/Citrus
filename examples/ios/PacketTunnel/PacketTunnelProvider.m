#import "PacketTunnelProvider.h"
#import <Citrus/Citrus.h>
#import <Network/Network.h>
#import <arpa/inet.h>

static NSError *TunnelError(NSString *description) {
    return [NSError errorWithDomain:@"org.citrus.sdk.demo" code:1
                            userInfo:@{NSLocalizedDescriptionKey: description}];
}

// Convert the SDK's exact CIDR geometry into Network Extension settings.
// Do not look up private utun descriptors or reimplement Citrus routing.
static NSArray<NSString *> *CIDRParts(NSString *cidr) {
    return [cidr componentsSeparatedByString:@"/"];
}
static NSString *MaskIPv4(NSInteger bits) {
    uint32_t mask = bits == 0 ? 0 : UINT32_MAX << (32 - (uint32_t)bits);
    return [NSString stringWithFormat:@"%u.%u.%u.%u", (mask >> 24) & 255,
            (mask >> 16) & 255, (mask >> 8) & 255, mask & 255];
}
static NSArray<NEIPv4Route *> *Routes4(NSArray<NSString *> *values) {
    NSMutableArray *out = [NSMutableArray array];
    for (NSString *value in values) {
        NSArray *p = CIDRParts(value);
        if (p.count == 2 && ![p[0] containsString:@":"] &&
            [p[1] integerValue] >= 0 && [p[1] integerValue] <= 32) {
            [out addObject:[[NEIPv4Route alloc] initWithDestinationAddress:p[0]
                subnetMask:MaskIPv4([p[1] integerValue])]];
        }
    }
    return out;
}
static NSArray<NEIPv6Route *> *Routes6(NSArray<NSString *> *values) {
    NSMutableArray *out = [NSMutableArray array];
    for (NSString *value in values) {
        NSArray *p = CIDRParts(value);
        if (p.count == 2 && [p[0] containsString:@":"] &&
            [p[1] integerValue] >= 0 && [p[1] integerValue] <= 128) {
            [out addObject:[[NEIPv6Route alloc] initWithDestinationAddress:p[0]
                networkPrefixLength:@([p[1] integerValue])]];
        }
    }
    return out;
}
static NEPacketTunnelNetworkSettings *SettingsFromJSON(NSString *json, NSError **error) {
    NSDictionary *value = [NSJSONSerialization JSONObjectWithData:[json dataUsingEncoding:NSUTF8StringEncoding]
                                                          options:0 error:error];
    if (![value isKindOfClass:NSDictionary.class] || ![value[@"mtu"] isKindOfClass:NSNumber.class]) {
        if (error && !*error) *error = TunnelError(@"Invalid Citrus network settings");
        return nil;
    }
    NEPacketTunnelNetworkSettings *settings =
        [[NEPacketTunnelNetworkSettings alloc] initWithTunnelRemoteAddress:@"127.0.0.1"];
    NSMutableArray *addresses = [NSMutableArray array], *prefixes = [NSMutableArray array];
    for (NSString *cidr in value[@"ipv4"]) {
        NSArray *p = CIDRParts(cidr);
        [addresses addObject:p[0]];
        [prefixes addObject:MaskIPv4([p[1] integerValue])];
    }
    if (addresses.count) {
        NEIPv4Settings *v4 = [[NEIPv4Settings alloc] initWithAddresses:addresses subnetMasks:prefixes];
        v4.includedRoutes = Routes4(value[@"includedRoutes"]);
        v4.excludedRoutes = Routes4(value[@"excludedRoutes"]);
        settings.IPv4Settings = v4;
    }
    addresses = [NSMutableArray array]; prefixes = [NSMutableArray array];
    for (NSString *cidr in value[@"ipv6"]) {
        NSArray *p = CIDRParts(cidr);
        [addresses addObject:p[0]];
        [prefixes addObject:@([p[1] integerValue])];
    }
    if (addresses.count) {
        NEIPv6Settings *v6 = [[NEIPv6Settings alloc] initWithAddresses:addresses networkPrefixLengths:prefixes];
        v6.includedRoutes = Routes6(value[@"includedRoutes"]);
        v6.excludedRoutes = Routes6(value[@"excludedRoutes"]);
        settings.IPv6Settings = v6;
    }
    NEDNSSettings *dns = [[NEDNSSettings alloc] initWithServers:value[@"dns"]];
    dns.matchDomains = @[@""];
    settings.DNSSettings = dns;
    settings.MTU = value[@"mtu"];
    return settings;
}

@interface PacketTunnelProvider ()
@property(nonatomic, strong) dispatch_queue_t lifecycle;
@property(nonatomic, strong) dispatch_queue_t pump;
@property(nonatomic, strong) CISdkPacketFlow *core;
@property(nonatomic, strong) nw_path_monitor_t monitor;
@property(nonatomic, copy) void (^pendingStart)(NSError *);
@property(nonatomic) BOOL running;
// A previous asynchronous settings operation must finish before another
// start is accepted on the same provider instance.
@property(nonatomic) BOOL settingsInFlight;
@property(nonatomic) NSTimeInterval firstWriteFailure;
@property(nonatomic) BOOL readOutstanding;
@property(nonatomic) NSUInteger generation;
@property(nonatomic) NSUInteger writeFailures;
@end

@implementation PacketTunnelProvider
- (instancetype)init {
    if ((self = [super init])) {
        _lifecycle = dispatch_queue_create("org.citrus.sdk.lifecycle", DISPATCH_QUEUE_SERIAL);
        _pump = dispatch_queue_create("org.citrus.sdk.output", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}
- (void)startTunnelWithOptions:(NSDictionary<NSString *,NSObject *> *)options
             completionHandler:(void (^)(NSError *))completionHandler {
    dispatch_async(self.lifecycle, ^{
        if (self.core || self.pendingStart || self.settingsInFlight) {
            completionHandler(TunnelError(@"Citrus is already starting or running"));
            return;
        }
        NSDictionary *provider = ((NETunnelProviderProtocol *)self.protocolConfiguration).providerConfiguration;
        NSString *yaml = provider[@"yaml"];
        if (![yaml isKindOfClass:NSString.class] || yaml.length == 0) {
            completionHandler(TunnelError(@"Missing YAML configuration"));
            return;
        }
        NSError *error = nil;
        NSURL *home = [[[NSFileManager defaultManager] URLsForDirectory:NSApplicationSupportDirectory
                                                              inDomains:NSUserDomainMask] firstObject];
        home = [home URLByAppendingPathComponent:@"Citrus" isDirectory:YES];
        if (!home || ![[NSFileManager defaultManager] createDirectoryAtURL:home withIntermediateDirectories:YES
                                                                 attributes:nil error:&error] ||
            !CISdkInitialize(home.path, &error)) {
            completionHandler(error ?: TunnelError(@"Cannot initialize Citrus"));
            return;
        }
        CISdkPacketFlow *core = CISdkStartPacketFlow(yaml, &error);
        if (!core) {
            completionHandler(error ?: TunnelError(@"Cannot start Citrus"));
            return;
        }
        self.core = core;
        self.pendingStart = completionHandler;
        NSUInteger generation = ++self.generation;
        NEPacketTunnelNetworkSettings *settings = SettingsFromJSON([core settings], &error);
        if (!settings) {
            [self failStart:error ?: TunnelError(@"Cannot create network settings")];
            return;
        }
        self.settingsInFlight = YES;
        [self setTunnelNetworkSettings:settings completionHandler:^(NSError *settingsError) {
            dispatch_async(self.lifecycle, ^{
                // A stop or fresh generation invalidates this asynchronous completion.
                if (self.generation != generation || self.core != core) {
                    // Stop interrupted the original settings installation.
                    // Do not admit a new start until this operation settles.
                    [self clearNetworkSettingsWithCompletion:nil];
                    return;
                }
                self.settingsInFlight = NO;
                if (settingsError) {
                    [self failStart:settingsError];
                    return;
                }
                self.running = YES;
                self.writeFailures = 0;
                self.firstWriteFailure = 0;
                void (^finish)(NSError *) = self.pendingStart;
                self.pendingStart = nil;
                [self startMonitor:generation];
                [self scheduleRead];
                [self startOutput:core generation:generation];
                finish(nil);
            });
        }];
    });
}

- (void)failStart:(NSError *)error {
    void (^finish)(NSError *) = self.pendingStart;
    self.pendingStart = nil;
    ++self.generation;
    NSError *stopError = nil;
    if (self.core && !CISdkStop(&stopError)) NSLog(@"Citrus stop error: %@", stopError.localizedDescription);
    self.core = nil;
    // Clear any settings which were partially applied. Startup completion is
    // reported once; no network settings from this generation survive failure.
    [self clearNetworkSettingsWithCompletion:^{
        finish(error);
    }];
}

- (void)clearNetworkSettingsWithCompletion:(void (^)(void))completion {
    self.settingsInFlight = YES;
    [self setTunnelNetworkSettings:nil completionHandler:^(__unused NSError *clearError) {
        dispatch_async(self.lifecycle, ^{
            self.settingsInFlight = NO;
            if (completion) completion();
        });
    }];
}

- (void)scheduleRead {
    if (!self.running || self.readOutstanding) return;
    self.readOutstanding = YES;
    NSUInteger generation = self.generation;
    __weak PacketTunnelProvider *weakSelf = self;
    [self.packetFlow readPacketsWithCompletionHandler:^(NSArray<NSData *> *packets, NSArray<NSNumber *> *families) {
        PacketTunnelProvider *selfRef = weakSelf;
        if (!selfRef) return;
        dispatch_async(selfRef.lifecycle, ^{
            selfRef.readOutstanding = NO;
            // Do not feed stale data to a new session. Keep at most one NE
            // read outstanding even while the old session is being stopped.
            if (selfRef.running && selfRef.generation == generation && packets.count == families.count) {
                for (NSUInteger offset = 0; offset < packets.count;) {
                    @autoreleasepool {
                        NSMutableData *batch = [NSMutableData data];
                        NSUInteger end = MIN(offset + 64, packets.count);
                        for (; offset < end; offset++) {
                            NSData *p = packets[offset];
                            if (p.length < 1 || p.length > 4096) continue;
                            uint8_t version = ((const uint8_t *)p.bytes)[0] >> 4;
                            int family = families[offset].intValue;
                            if (!((version == 4 && family == AF_INET) || (version == 6 && family == AF_INET6))) continue;
                            uint16_t length = htons((uint16_t)p.length);
                            [batch appendBytes:&length length:sizeof(length)];
                            [batch appendData:p];
                        }
                        if (batch.length) [selfRef.core pushBatch:batch];
                    }
                }
            }
            [selfRef scheduleRead];
        });
    }];
}

- (void)startOutput:(CISdkPacketFlow *)core generation:(NSUInteger)generation {
    __weak PacketTunnelProvider *weakSelf = self;
    dispatch_async(self.pump, ^{
        while (YES) {
            @autoreleasepool {
                NSError *error = nil;
                NSData *batch = [core readBatch:64 error:&error];
                PacketTunnelProvider *selfRef = weakSelf;
                if (!selfRef) return;
                if (!batch) {
                    dispatch_async(selfRef.lifecycle, ^{
                        if (selfRef.running && selfRef.generation == generation)
                            [selfRef cancelTunnelWithError:error ?: TunnelError(@"Citrus packet reader closed")];
                    });
                    return;
                }
                // Serial synchronous write: no unbounded fast-producer backlog.
                __block BOOL active = NO;
                __block BOOL rejected = NO;
                dispatch_sync(selfRef.lifecycle, ^{
                    active = selfRef.running && selfRef.generation == generation;
                    if (!active) return;
                    const uint8_t *bytes = batch.bytes;
                    NSUInteger offset = 0;
                    NSMutableArray *packets = [NSMutableArray array], *families = [NSMutableArray array];
                    BOOL malformed = NO;
                    while (offset + 2 <= batch.length) {
                        NSUInteger len = ((NSUInteger)bytes[offset] << 8) | bytes[offset + 1];
                        offset += 2;
                        if (!len || len > batch.length - offset) { malformed = YES; break; }
                        uint8_t version = bytes[offset] >> 4;
                        if (version != 4 && version != 6) { malformed = YES; break; }
                        [packets addObject:[NSData dataWithBytes:bytes + offset length:len]];
                        [families addObject:@(version == 4 ? AF_INET : AF_INET6)];
                        offset += len;
                    }
                    if (malformed || offset != batch.length || !packets.count) {
                        selfRef.running = NO;
                        [selfRef cancelTunnelWithError:TunnelError(@"Invalid Citrus packet batch")];
                        return;
                    }
                    if ([selfRef.packetFlow writePackets:packets withProtocols:families]) {
                        selfRef.writeFailures = 0;
                    } else {
                        rejected = YES;
                        NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
                        if (selfRef.writeFailures++ == 0) selfRef.firstWriteFailure = now;
                        if (selfRef.writeFailures >= 10 && now - selfRef.firstWriteFailure >= 2.0) {
                            selfRef.running = NO;
                            [selfRef cancelTunnelWithError:TunnelError(@"Network Extension repeatedly rejected packet output")];
                        }
                    }
                });
                if (!active) return;
                // Repeated backpressure must not busy-spin the output pump.
                if (rejected) [NSThread sleepForTimeInterval:0.01];
            }
        }
    });
}

- (void)startMonitor:(NSUInteger)generation {
    self.monitor = nw_path_monitor_create();
    nw_path_monitor_set_queue(self.monitor, self.lifecycle);
    __weak PacketTunnelProvider *weakSelf = self;
    __block BOOL first = YES;
    nw_path_monitor_set_update_handler(self.monitor, ^(nw_path_t path) {
        PacketTunnelProvider *selfRef = weakSelf;
        if (!selfRef || !selfRef.running || selfRef.generation != generation) return;
        BOOL available = nw_path_get_status(path) == nw_path_status_satisfied;
        selfRef.reasserting = !available;
        if (!first && available) {
            NSError *error = nil;
            if (!CISdkResetNetwork(&error)) NSLog(@"Citrus network reset: %@", error.localizedDescription);
        }
        first = NO;
    });
    nw_path_monitor_start(self.monitor);
}

- (void)stopTunnelWithReason:(NEProviderStopReason)reason completionHandler:(void (^)(void))completionHandler {
    dispatch_async(self.lifecycle, ^{
        self.running = NO;
        self.reasserting = NO;
        ++self.generation;
        if (self.monitor) { nw_path_monitor_cancel(self.monitor); self.monitor = nil; }
        void (^unfinished)(NSError *) = self.pendingStart;
        self.pendingStart = nil;
        if (unfinished) unfinished(TunnelError(@"Tunnel stopped before startup finished"));
        if (self.core) {
            NSLog(@"Citrus packet drops ingress=%lld egress=%lld",
                  (long long)[self.core ingressDropped], (long long)[self.core egressDropped]);
            NSError *error = nil;
            if (!CISdkStop(&error)) NSLog(@"Citrus stop: %@",error.localizedDescription);
            self.core = nil;
        }
        // The system removes NE network settings as part of stopping provider.
        completionHandler();
    });
}
@end
