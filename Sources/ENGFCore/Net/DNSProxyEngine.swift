import ENGFRust
import Foundation

public struct DNSListGroup: Codable, Sendable, Equatable {
    public static let maximumNameLength = 200
    public static let maximumGroups = 512
    public var list: String
    public var answer: BlocklistDNSAnswer
    public var suffixes: [String]

    public init(list: String, answer: BlocklistDNSAnswer, suffixes: [String]) {
        self.list = list; self.answer = answer; self.suffixes = suffixes
    }
}

public struct DNSProxySettings: Codable, Sendable, Equatable {
    public var blockedSuffixes: [String]
    public var overrides: [String]
    public var sinkholeAddress: String
    public var upstream: String
    public var blockedTypes: [UInt16]?
    public var applicationResolvers: [String]?
    public var domainResolvers: [String]?
    public var networkDNSUntil: Date?
    public var listGroups: [DNSListGroup]?

    public static let maximumBytes = 33_554_432

    public init(blockedSuffixes: [String] = [], overrides: [String] = [], sinkholeAddress: String = "", upstream: String = "",
                blockedTypes: [UInt16]? = nil, applicationResolvers: [String]? = nil, domainResolvers: [String]? = nil,
                networkDNSUntil: Date? = nil, listGroups: [DNSListGroup]? = nil) {
        self.networkDNSUntil = networkDNSUntil
        self.listGroups = listGroups.flatMap { $0.isEmpty ? nil : $0 }
        self.domainResolvers = domainResolvers.flatMap { $0.isEmpty ? nil : $0 }
        self.applicationResolvers = applicationResolvers.flatMap { $0.isEmpty ? nil : $0 }
        self.blockedTypes = blockedTypes.flatMap { $0.isEmpty ? nil : $0 }
        self.blockedSuffixes = blockedSuffixes; self.overrides = overrides
        self.sinkholeAddress = sinkholeAddress; self.upstream = upstream
    }

    public init?(data: Data) {
        guard data.count <= Self.maximumBytes, let value = try? JSONDecoder().decode(Self.self, from: data) else { return nil }
        self = value
    }

    public func usesNetworkDNS(at now: Date) -> Bool { networkDNSUntil.map { now < $0 } ?? false }

    public func encoded() -> Data? { try? JSONEncoder().encode(self) }

    public var policy: DNSFirewallPolicy {
        let sinkhole = IPAddress(sinkholeAddress.trimmingCharacters(in: .whitespaces))
        let sinkholeAction: DNSBlockAction = sinkhole.map { .sinkhole([$0]) } ?? .nxdomain
        let lists = (listGroups ?? []).map { group -> DNSFirewallPolicy.ListSuffixes in
            let action: DNSBlockAction? = switch group.answer {
            case .nxdomain: .nxdomain
            case .noData: .noData
            case .sinkhole: sinkholeAction
            case .reportOnly: nil
            }
            return .init(list: group.list, action: action, suffixes: group.suffixes)
        }
        return DNSFirewallPolicy(blockedSuffixes: blockedSuffixes, blockAction: sinkholeAction, blockedTypes: Set(blockedTypes ?? []),
                                 lists: lists, hosts: overrides)
    }

    public var upstreams: DNSUpstreamSet? {
        guard let own = DNSUpstreamSet.parse(upstream).set else { return nil }
        return DNSUpstreamSet(own.upstreams + DNSResolverPreset.backups(after: own.upstreams)) ?? own
    }

    public var backupUpstreams: [DNSUpstream] {
        DNSUpstreamSet.parse(upstream).set.map { DNSResolverPreset.backups(after: $0.upstreams) } ?? []
    }

    public static let maximumApplicationResolvers = 32
    public static let maximumDomainResolvers = 32

    public var upstreamsByDomain: [(suffix: String, set: DNSUpstreamSet)] {
        Self.choices(in: (domainResolvers ?? []).prefix(Self.maximumDomainResolvers), isDomain: true).map { (suffix: $0.key, set: $0.set) }
    }

    public var upstreamsByApplication: [String: DNSUpstreamSet] {
        Dictionary(Self.choices(in: (applicationResolvers ?? []).prefix(Self.maximumApplicationResolvers), isDomain: false), uniquingKeysWith: { $1 })
    }

    private static func choices(in lines: ArraySlice<String>, isDomain: Bool) -> [(key: String, set: DNSUpstreamSet)] {
        lines.compactMap { line in
            var line = line
            guard let found = line.withUTF8({ engf_dns_server_choice($0.baseAddress, $0.count, isDomain) }) else { return nil }
            var block = PcapBlock(found)
            let key = block.text()
            return DNSUpstreamSet.parse(block.text()).set.map { (key, $0) }
        }
    }
}

private final class DNSRoutes: @unchecked Sendable {
    enum Choice {
        case domain(Int), application(Int)
        case configured, original
    }

    private let routes: OpaquePointer

    init(hasConfigured: Bool = false, networkDNSUntil: Date? = nil, serverNames: [String] = [], domains: [String] = [], applications: [String] = []) {
        routes = engf_dns_routes_new(hasConfigured, networkDNSUntil?.timeIntervalSinceReferenceDate ?? .nan)
        for (kind, keys) in [serverNames, domains, applications].enumerated() {
            for (place, key) in keys.enumerated() {
                var key = key
                key.withUTF8 { engf_dns_routes_add(routes, UInt8(kind), $0.baseAddress, $0.count, place) }
            }
        }
    }

    deinit { engf_dns_routes_free(routes) }

    func choose(name: String?, application: String?, at now: Date) -> Choice {
        func withText<T>(_ text: String?, _ body: (UnsafePointer<UInt8>?, Int) -> T) -> T {
            guard let text else { return body(nil, 0) }
            return text.withCString { start in start.withMemoryRebound(to: UInt8.self, capacity: text.utf8.count + 1) { body($0, text.utf8.count) } }
        }
        var place = 0
        let code = withText(name) { name, length in
            withText(application) { engf_dns_routes_choose(routes, name, length, $0, $1, now.timeIntervalSinceReferenceDate, &place) }
        }
        return switch code { case 1: .configured; case 2: .domain(place); case 3: .application(place); default: .original }
    }
}

public enum DNSCheck {
    public static let suffix = "dnscheck.engf.test"
    public static let address = "192.0.2.53"

    public static func name(token: String) -> String { token + "." + suffix }

    static func reply(to packet: DNSPacket) -> Data? {
        guard let question = packet.question,
              DomainName.normalize(question.name).hasSuffix("." + suffix), let mine = IPAddress(address) else { return nil }
        let answer = question.type == .a ? try? DNSResponseBuilder.answer(to: packet, addresses: [mine], ttl: 0) : try? DNSResponseBuilder.noData(to: packet)
        return answer.map { Data($0.bytes()) }
    }
}

public final class DNSProxyEngine: @unchecked Sendable {
    private static let maxInFlight = FilterLimits.dnsInFlight
    private static let maxPassthroughResolvers = 32

    private let transport: any DNSQueryTransport
    private let clock: @Sendable () -> Date
    public let queryLog = DNSQueryLog()
    public var onCommandAnswer: (@Sendable (DNSCommandAnswer) -> Void)?
    private let cache: DNSResponseCache
    private let lock = NSLock()
    private var policy = DNSFirewallPolicy()
    private var configured: DNSResolver?
    private var routes = DNSRoutes()
    private var perApplication: [DNSResolver] = []
    private var perDomain: [DNSResolver] = []
    private var networkRoutes = DNSRoutes()
    private var networkServers: [Set<IPAddress>] = []
    private var passthrough: [DNSUpstream: DNSResolver] = [:]

    public init(transport: any DNSQueryTransport = NetworkDNSQueryTransport(), clock: @escaping @Sendable () -> Date = { Date() },
                cache: DNSResponseCache = DNSResponseCache()) {
        self.cache = cache
        self.transport = transport
        self.clock = clock
    }

    public func update(_ settings: DNSProxySettings) {
        let policy = settings.policy
        let upstreams = settings.upstreams
        let resolver = upstreams.map { made(policy, $0, scope: "configured") }
        let byApplication = Array(settings.upstreamsByApplication)
        let appOwn = byApplication.map { made(policy, $0.value, scope: "app:" + $0.key) }
        let byDomain = settings.upstreamsByDomain
        let domainOwn = byDomain.map { made(policy, $0.set, scope: "domain:" + $0.suffix) }
        let own = DNSUpstreamSet.parse(settings.upstream).set?.upstreams ?? []
        let everyUpstream = own + byApplication.flatMap(\.value.upstreams) + byDomain.flatMap(\.set.upstreams)
        let routes = DNSRoutes(hasConfigured: resolver != nil, networkDNSUntil: settings.networkDNSUntil, serverNames: everyUpstream.compactMap(\.host),
                               domains: byDomain.map(\.suffix), applications: byApplication.map(\.key))
        lock.withLock {
            self.policy = policy
            self.routes = routes
            configured = resolver
            perApplication = appOwn
            perDomain = domainOwn
            passthrough.removeAll()
        }
        cache.invalidate()
    }

    @discardableResult
    public func updateNetworkDomains(_ entries: [SystemDNS.Scoped]) -> Int {
        var byDomain: [String: Set<IPAddress>] = [:]
        for entry in entries {
            let servers = Set(entry.servers.compactMap(Self.address))
            guard !servers.isEmpty else { continue }
            for domain in entry.domains.map(DomainName.normalize) where !domain.isEmpty { byDomain[domain, default: []].formUnion(servers) }
        }
        let domains = byDomain.keys.sorted()
        let servers = domains.map { byDomain[$0] ?? [] }
        let routes = DNSRoutes(domains: domains)
        lock.withLock {
            networkRoutes = routes
            networkServers = servers
        }
        cache.invalidate()
        return domains.count
    }

    private static func address(_ text: String) -> IPAddress? {
        text.split(separator: "%").first.flatMap { IPAddress(String($0)) }
    }

    private func isOfNetwork(_ name: String?, server: String, at now: Date) -> Bool {
        guard let name, !networkServers.isEmpty, case .domain(let place) = networkRoutes.choose(name: name, application: nil, at: now),
              let address = Self.address(server) else { return false }
        return networkServers[place].contains(address)
    }

    public func answersLocally(_ name: String) -> Bool {
        let decision = lock.withLock { policy.evaluate(name: name, activeProfile: "default") }
        if case .forward = decision { return false }
        return true
    }

    public func invalidateCache() { cache.invalidate() }

    private func made(_ policy: DNSFirewallPolicy, _ upstreams: DNSUpstreamSet, scope: String) -> DNSResolver {
        DNSResolver(policy: policy, upstreams: upstreams, transport: transport, maxInFlight: Self.maxInFlight, cache: cache, cacheScope: scope)
    }

    public func resolve(_ query: Data, originalHost: String, originalPort: UInt16, application: String? = nil) async -> Data? {
        await answer(query, originalHost: originalHost, originalPort: originalPort, application: application)?.reply
    }

    public enum AnswerSource: Sendable {
        case shared
        case program
        case original
    }

    public func answer(_ query: Data, originalHost: String, originalPort: UInt16, application: String? = nil, isProven: Bool = true) async -> (reply: Data, source: AnswerSource)? {
        let parsed = Result { try DNSPacket.parse(query) }
        let packet = try? parsed.get()
        if let own = packet.flatMap(DNSCheck.reply) { return (own, .program) }
        let name = (packet.map(DNSMessage.query(in:)) ?? DNSMessage.query(in: query))?.name
        let now = clock()
        let chosen: (resolver: DNSResolver, source: AnswerSource)? = lock.withLock {
            switch routes.choose(name: name, application: isProven ? application : nil, at: now) {
            case .domain(let place): return (perDomain[place], .shared)
            case .application where isOfNetwork(name, server: originalHost, at: now), .configured where isOfNetwork(name, server: originalHost, at: now): break
            case .application(let place): return (perApplication[place], .program)
            case .configured: if let configured { return (configured, .shared) }
            case .original: break
            }
            guard let server = DNSUpstream(.plain(host: originalHost, port: originalPort)),
                  let upstreams = DNSUpstreamSet([server]) else { return nil }
            if let known = passthrough[server] { return (known, .original) }
            if passthrough.count >= Self.maxPassthroughResolvers { passthrough.removeAll() }
            let created = made(policy, upstreams, scope: "original:\(originalHost):\(originalPort)")
            passthrough[server] = created
            return (created, .original)
        }
        guard let (resolver, source) = chosen else { return nil }
        let started = Date()
        let outcome = await resolver.resolve(query, parsed: parsed)
        let milliseconds = Int(Date().timeIntervalSince(started) * 1000)
        if let withheld = withholdCommand(outcome, query: query, originalHost: originalHost, application: application) {
            queryLog.record(withheld, application: application, milliseconds: milliseconds)
            return (try? DNSResponseBuilder.noData(to: parsed.get())).map { (Data($0.bytes()), source) }
        }
        let reported = name.flatMap { name in lock.withLock { policy.reported(name, activeProfile: "default") } }
        queryLog.record(outcome.event, application: application, milliseconds: milliseconds,
                        wouldBlock: reported.map { "\($0.list) (\($0.suffix))" })
        return outcome.response.map { ($0, source) }
    }

    private func withholdCommand(_ outcome: ResolveOutcome, query: Data, originalHost: String, application: String?) -> ResolvedQuery? {
        let event = outcome.event
        guard let type = event.qtype, let response = outcome.response, let found = DNSTXTInspector.withheld(type, answer: response) else { return nil }
        let withheld = { (reason: String) in
            ResolvedQuery(id: event.id, name: event.name, qtype: event.qtype, decision: event.decision, outcome: .answeredBlocked(matched: reason))
        }
        guard case .command(let text) = found else { return withheld("unreadable TXT answer") }
        let upstream: DNSUpstream?
        switch event.outcome {
        case .forwarded(let answered): upstream = answered
        case .cached(let answered, _): upstream = answered
        default: upstream = nil
        }
        let answer = DNSCommandAnswer(name: event.name ?? "", application: application, server: upstream?.logName ?? originalHost,
                                      host: upstream?.host ?? originalHost, excerpt: DNSTXTInspector.excerpt(text), at: clock())
        onCommandAnswer?(answer)
        return withheld("command in TXT answer")
    }
}
