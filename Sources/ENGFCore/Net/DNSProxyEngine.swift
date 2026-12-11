import Foundation

public struct DNSProxySettings: Codable, Sendable, Equatable {
    public var blockedSuffixes: [String]
    public var overrides: [String]
    public var sinkholeAddress: String
    public var upstream: String
    public var blockedTypes: [UInt16]?

    public static let maximumBytes = 33_554_432

    public init(blockedSuffixes: [String] = [], overrides: [String] = [], sinkholeAddress: String = "", upstream: String = "",
                blockedTypes: [UInt16]? = nil) {
        self.blockedTypes = blockedTypes.flatMap { $0.isEmpty ? nil : $0 }
        self.blockedSuffixes = blockedSuffixes; self.overrides = overrides
        self.sinkholeAddress = sinkholeAddress; self.upstream = upstream
    }

    public init?(data: Data) {
        guard data.count <= Self.maximumBytes, let value = try? JSONDecoder().decode(Self.self, from: data) else { return nil }
        self = value
    }

    public func encoded() -> Data? { try? JSONEncoder().encode(self) }

    public var policy: DNSFirewallPolicy {
        var table: [String: [IPAddress]] = [:]
        for line in overrides {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count > 1, let address = IPAddress(fields[0]) else { continue }
            for name in fields.dropFirst() { table[DomainName.normalize(name), default: []].append(address) }
        }
        let sinkhole = IPAddress(sinkholeAddress.trimmingCharacters(in: .whitespaces))
        return DNSFirewallPolicy(blockedSuffixes: blockedSuffixes, blockAction: sinkhole.map { .sinkhole([$0]) } ?? .nxdomain,
                                 overridesByProfile: ["default": table], blockedTypes: Set(blockedTypes ?? []))
    }

    public var upstreams: DNSUpstreamSet? { DNSUpstreamSet.parse(upstream).set }
}

public enum DNSCheck {
    public static let suffix = "dnscheck.engf.test"
    public static let address = "192.0.2.53"

    public static func name(token: String) -> String { token + "." + suffix }

    static func reply(to query: Data) -> Data? {
        guard let packet = try? DNSPacket.parse(query), let question = packet.question,
              DomainName.normalize(question.name).hasSuffix("." + suffix), let mine = IPAddress(address) else { return nil }
        let answer = question.type == .a ? try? DNSResponseBuilder.answer(to: packet, addresses: [mine], ttl: 0) : try? DNSResponseBuilder.noData(to: packet)
        return answer.map { Data($0.bytes()) }
    }
}

public final class DNSProxyEngine: @unchecked Sendable {
    private static let maxInFlight = 512
    private static let maxPassthroughResolvers = 32

    private let transport: any DNSQueryTransport
    private let lock = NSLock()
    private var policy = DNSFirewallPolicy()
    private var configured: DNSResolver?
    private var upstreamHosts: Set<String> = []
    private var passthrough: [DNSUpstream: DNSResolver] = [:]

    public init(transport: any DNSQueryTransport = NetworkDNSQueryTransport()) {
        self.transport = transport
    }

    public func update(_ settings: DNSProxySettings) {
        let policy = settings.policy
        let upstreams = settings.upstreams
        let resolver = upstreams.map { DNSResolver(policy: policy, upstreams: $0, transport: transport, maxInFlight: Self.maxInFlight) }
        lock.withLock {
            self.policy = policy
            configured = resolver
            upstreamHosts = Set(upstreams?.upstreams.compactMap { $0.host.map(DomainName.normalize) } ?? [])
            passthrough.removeAll()
        }
    }

    public func resolve(_ query: Data, originalHost: String, originalPort: UInt16) async -> Data? {
        if let own = DNSCheck.reply(to: query) { return own }
        let name = DNSMessage.query(in: query)?.name
        let resolver: DNSResolver? = lock.withLock {
            if let configured, !(name.map(upstreamHosts.contains) ?? false) { return configured }
            guard let server = DNSUpstream(.plain(host: originalHost, port: originalPort)),
                  let upstreams = DNSUpstreamSet([server]) else { return nil }
            if let known = passthrough[server] { return known }
            if passthrough.count >= Self.maxPassthroughResolvers { passthrough.removeAll() }
            let made = DNSResolver(policy: policy, upstreams: upstreams, transport: transport, maxInFlight: Self.maxInFlight)
            passthrough[server] = made
            return made
        }
        return await resolver?.resolve(query).response
    }
}
