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
        var table: [String: [IPAddress]] = [:]
        for line in overrides {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count > 1, let address = IPAddress(fields[0]) else { continue }
            for name in fields.dropFirst() { table[DomainName.normalize(name), default: []].append(address) }
        }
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
        return DNSFirewallPolicy(blockedSuffixes: blockedSuffixes, blockAction: sinkholeAction,
                                 overridesByProfile: ["default": table], blockedTypes: Set(blockedTypes ?? []), lists: lists)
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
        var found: [(suffix: String, set: DNSUpstreamSet)] = []
        for line in (domainResolvers ?? []).prefix(Self.maximumDomainResolvers) {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            let suffix = DomainName.normalize(fields.first ?? "")
            guard fields.count > 1, DomainName.isValid(suffix),
                  let set = DNSUpstreamSet.parse(fields.dropFirst().joined(separator: " ")).set else { continue }
            found.append((suffix, set))
        }
        return found.sorted { $0.suffix.count > $1.suffix.count }
    }

    public var upstreamsByApplication: [String: DNSUpstreamSet] {
        var found: [String: DNSUpstreamSet] = [:]
        for line in (applicationResolvers ?? []).prefix(Self.maximumApplicationResolvers) {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count > 1, let set = DNSUpstreamSet.parse(fields.dropFirst().joined(separator: " ")).set else { continue }
            found[fields[0].lowercased()] = set
        }
        return found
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
    private var networkDNSUntil: Date?
    public let queryLog = DNSQueryLog()
    public var onCommandAnswer: (@Sendable (DNSCommandAnswer) -> Void)?
    private let cache: DNSResponseCache
    private let lock = NSLock()
    private var policy = DNSFirewallPolicy()
    private var configured: DNSResolver?
    private var upstreamHosts: Set<String> = []
    private var perApplication: [String: DNSResolver] = [:]
    private var perDomain: [(suffix: String, resolver: DNSResolver)] = []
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
        let byApplication = settings.upstreamsByApplication
        let appOwn = byApplication.reduce(into: [String: DNSResolver]()) { $0[$1.key] = made(policy, $1.value, scope: "app:" + $1.key) }
        let byDomain = settings.upstreamsByDomain
        let domainOwn = byDomain.map { (suffix: $0.suffix, resolver: made(policy, $0.set, scope: "domain:" + $0.suffix)) }
        let own = DNSUpstreamSet.parse(settings.upstream).set?.upstreams ?? []
        let everyUpstream = own + byApplication.values.flatMap(\.upstreams) + byDomain.flatMap(\.set.upstreams)
        lock.withLock {
            self.policy = policy
            networkDNSUntil = settings.networkDNSUntil
            configured = resolver
            perApplication = appOwn
            perDomain = domainOwn
            upstreamHosts = Set(everyUpstream.compactMap { $0.host.map(DomainName.normalize) })
            passthrough.removeAll()
        }
        cache.invalidate()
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
        let parsed = Result { try DNSPacket.parse(query) }
        let packet = try? parsed.get()
        if let own = packet.flatMap(DNSCheck.reply) { return own }
        let name = (packet.map(DNSMessage.query(in:)) ?? DNSMessage.query(in: query))?.name
        let now = clock()
        let resolver: DNSResolver? = lock.withLock {
            let ownDNS = networkDNSUntil.map { now < $0 } ?? false
            let isResolverName = name.map(upstreamHosts.contains) ?? false
            if !isResolverName, !ownDNS, let name, let own = Self.match(domain: name, in: perDomain) { return own }
            if !isResolverName, !ownDNS, let own = Self.match(application, in: perApplication) { return own }
            if let configured, !isResolverName, !ownDNS { return configured }
            guard let server = DNSUpstream(.plain(host: originalHost, port: originalPort)),
                  let upstreams = DNSUpstreamSet([server]) else { return nil }
            if let known = passthrough[server] { return known }
            if passthrough.count >= Self.maxPassthroughResolvers { passthrough.removeAll() }
            let created = made(policy, upstreams, scope: "original:\(originalHost):\(originalPort)")
            passthrough[server] = created
            return created
        }
        guard let resolver else { return nil }
        let started = Date()
        let outcome = await resolver.resolve(query, parsed: parsed)
        let milliseconds = Int(Date().timeIntervalSince(started) * 1000)
        if let withheld = withholdCommand(outcome, query: query, originalHost: originalHost, application: application) {
            queryLog.record(withheld, application: application, milliseconds: milliseconds)
            return (try? DNSResponseBuilder.noData(to: parsed.get())).map { Data($0.bytes()) }
        }
        let reported = name.flatMap { name in lock.withLock { policy.reported(name, activeProfile: "default") } }
        queryLog.record(outcome.event, application: application, milliseconds: milliseconds,
                        wouldBlock: reported.map { "\($0.list) (\($0.suffix))" })
        return outcome.response
    }

    private func withholdCommand(_ outcome: ResolveOutcome, query: Data, originalHost: String, application: String?) -> ResolvedQuery? {
        let event = outcome.event
        guard DNSTXTInspector.applies(to: event.qtype), let response = outcome.response else { return nil }
        let withheld = { (reason: String) in
            ResolvedQuery(id: event.id, name: event.name, qtype: event.qtype, decision: event.decision, outcome: .answeredBlocked(matched: reason))
        }
        guard let texts = DNSTXTInspector.texts(in: response) else { return withheld("unreadable TXT answer") }
        guard let text = texts.first(where: DNSTXTInspector.isCommand) else { return nil }
        let upstream: DNSUpstream?
        switch event.outcome {
        case .forwarded(let answered): upstream = answered
        case .cached(let answered, _): upstream = answered
        default: upstream = nil
        }
        let found = DNSCommandAnswer(name: event.name ?? "", application: application, server: upstream?.logName ?? originalHost,
                                     host: upstream?.host ?? originalHost, excerpt: DNSTXTInspector.excerpt(text), at: clock())
        onCommandAnswer?(found)
        return withheld("command in TXT answer")
    }

    private static func match(domain name: String, in table: [(suffix: String, resolver: DNSResolver)]) -> DNSResolver? {
        let host = DomainName.normalize(name)
        return table.first { host == $0.suffix || host.hasSuffix("." + $0.suffix) }?.resolver
    }

    private static func match(_ application: String?, in table: [String: DNSResolver]) -> DNSResolver? {
        guard let id = application?.lowercased(), !table.isEmpty else { return nil }
        if let exact = table[id] { return exact }
        return table.filter { id.hasPrefix($0.key + ".") }.max { $0.key.count < $1.key.count }?.value
    }
}
