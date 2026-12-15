import Foundation

public enum SiteCheckOutcome: String, Sendable, Equatable {
    case passed
    case warning
    case failed
    case skipped
}

public struct SiteCheckStep: Sendable, Equatable, Identifiable {
    public enum Kind: Int, Sendable, CaseIterable {
        case rules, dnsProtection, systemDNS, encryptedDNS, tcp443, tcp80, tls, route

        public var title: String {
            switch self {
            case .rules: "eNGF rules"
            case .dnsProtection: "DNS Protection"
            case .systemDNS: "System DNS"
            case .encryptedDNS: "Encrypted DNS"
            case .tcp443: "TCP 443"
            case .tcp80: "TCP 80"
            case .tls: "TLS"
            case .route: "Route"
            }
        }
    }

    public let kind: Kind
    public let outcome: SiteCheckOutcome
    public let detail: String
    public let milliseconds: Double?
    public var id: Int { kind.rawValue }

    public init(_ kind: Kind, _ outcome: SiteCheckOutcome, _ detail: String, milliseconds: Double? = nil) {
        self.kind = kind; self.outcome = outcome; self.detail = detail; self.milliseconds = milliseconds
    }
}

public struct SiteVerdictLine: Sendable, Equatable {
    public var app: String
    public var action: RuleAction
    public var source: Verdict.Source
    public var reason: String

    public init(app: String, action: RuleAction, source: Verdict.Source, reason: String) {
        self.app = app; self.action = action; self.source = source; self.reason = reason
    }
}

public enum SiteDNSPolicy: Sendable, Equatable {
    case off
    case forwarded
    case blocked(matched: String)
    case overridden([String])
}

public enum SiteLookup: Sendable, Equatable {
    case answered([String], milliseconds: Double)
    case nonexistent(milliseconds: Double)
    case refused(milliseconds: Double)
    case failed(String, milliseconds: Double?)

    var milliseconds: Double? {
        switch self {
        case .answered(_, let ms), .nonexistent(let ms), .refused(let ms): ms
        case .failed(_, let ms): ms
        }
    }
}

public enum SiteConnect: Sendable, Equatable {
    case connected(milliseconds: Double, interface: String?)
    case failed(String, milliseconds: Double?)
}

public struct SiteHandshake: Sendable, Equatable {
    public var protocolVersion: String?
    public var subject: String?
    public var issuer: String?
    public var notBefore: Date?
    public var notAfter: Date?
    public var isTrusted: Bool
    public var trustError: String?
    public var nameMatches: Bool
    public var error: String?
    public var milliseconds: Double?

    public init(protocolVersion: String? = nil, subject: String? = nil, issuer: String? = nil, notBefore: Date? = nil, notAfter: Date? = nil,
                isTrusted: Bool = false, trustError: String? = nil, nameMatches: Bool = true, error: String? = nil, milliseconds: Double? = nil) {
        self.protocolVersion = protocolVersion; self.subject = subject; self.issuer = issuer; self.notBefore = notBefore; self.notAfter = notAfter
        self.isTrusted = isTrusted; self.trustError = trustError; self.nameMatches = nameMatches; self.error = error; self.milliseconds = milliseconds
    }
}

public protocol SiteProbes: Sendable {
    func systemLookup(_ host: String) async -> SiteLookup
    func encryptedLookup(_ host: String, via upstream: DNSUpstream) async -> SiteLookup
    func connect(to address: String, port: UInt16) async -> SiteConnect
    func handshake(to address: String, serverName: String) async -> SiteHandshake
}

public struct SiteCheckReport: Sendable, Equatable {
    public var steps: [SiteCheckStep]
    public var conclusion: String
}

public enum SiteCheck {
    public static func rulesStep(_ lines: [SiteVerdictLine]) -> SiteCheckStep {
        guard !lines.isEmpty else { return SiteCheckStep(.rules, .skipped, "No application has connected yet, so there is nothing to test") }
        let denied = lines.filter { $0.action == .deny }
        let asked = lines.filter { $0.action == .ask }
        if !denied.isEmpty {
            return SiteCheckStep(.rules, .failed, "Blocked for \(names(denied)): \(cause(denied[0]))")
        }
        if !asked.isEmpty {
            return SiteCheckStep(.rules, .warning, "Would ask first for \(names(asked)): \(cause(asked[0]))")
        }
        return SiteCheckStep(.rules, .passed, "Allowed for all \(lines.count) known application\(lines.count == 1 ? "" : "s")")
    }

    private static func names(_ lines: [SiteVerdictLine]) -> String {
        let shown = lines.prefix(3).map(\.app).joined(separator: ", ")
        return lines.count > 3 ? "\(shown) and \(lines.count - 3) more" : shown
    }

    static func cause(_ line: SiteVerdictLine) -> String {
        switch line.source {
        case .lockdown: "Lockdown is on"
        case .vpnKillSwitch: "the VPN kill switch is on"
        case .blocklist(_, let entry): "the blocklist entry \(entry)"
        case .rule: "a rule (\(line.reason))"
        default: line.reason
        }
    }

    public static func dnsProtectionStep(_ policy: SiteDNSPolicy) -> SiteCheckStep {
        switch policy {
        case .off: SiteCheckStep(.dnsProtection, .skipped, "DNS Protection is off")
        case .forwarded: SiteCheckStep(.dnsProtection, .passed, "The name is passed on to the resolver")
        case .blocked(let matched): SiteCheckStep(.dnsProtection, .failed, "DNS Protection refuses the name (matches \(matched))")
        case .overridden(let addresses): SiteCheckStep(.dnsProtection, .warning, "DNS Protection answers the name itself with \(addresses.joined(separator: ", "))")
        }
    }

    public static func dnsSteps(system: SiteLookup, encrypted: SiteLookup?, sinkhole: String?) -> [SiteCheckStep] {
        let systemStep = lookupStep(.systemDNS, system, sinkhole: sinkhole)
        guard let encrypted else {
            return [systemStep, SiteCheckStep(.encryptedDNS, .skipped, "No encrypted resolver is set in DNS Protection")]
        }
        var encryptedStep = lookupStep(.encryptedDNS, encrypted, sinkhole: sinkhole)
        if encryptedStep.outcome == .failed, case .answered = system {
            let why = encryptedStep.detail.replacingOccurrences(of: "Blocked: ", with: "")
            encryptedStep = SiteCheckStep(.encryptedDNS, .failed, "The encrypted resolver does not resolve it, the system resolver does: \(why)", milliseconds: encrypted.milliseconds)
        } else if encryptedStep.outcome == .passed, case .answered(let a, _) = system, case .answered(let b, _) = encrypted, Set(a).isDisjoint(with: b) {
            encryptedStep = SiteCheckStep(.encryptedDNS, .passed, "\(b.prefix(3).joined(separator: ", ")), other addresses than the system resolver gave (usual for sites with many servers)", milliseconds: encrypted.milliseconds)
        }
        return [systemStep, encryptedStep]
    }

    private static func lookupStep(_ kind: SiteCheckStep.Kind, _ lookup: SiteLookup, sinkhole: String?) -> SiteCheckStep {
        switch lookup {
        case .answered(let addresses, let ms):
            if isBlockAnswer(addresses, sinkhole: sinkhole) {
                return SiteCheckStep(kind, .failed, "Blocked: the answer is \(addresses.joined(separator: ", ")), which a blocklist gives for blocked names", milliseconds: ms)
            }
            return SiteCheckStep(kind, .passed, addresses.prefix(3).joined(separator: ", "), milliseconds: ms)
        case .nonexistent(let ms):
            return SiteCheckStep(kind, .failed, "Blocked or mistyped: the resolver says the name does not exist", milliseconds: ms)
        case .refused(let ms):
            return SiteCheckStep(kind, .failed, "Blocked: the resolver refused the question", milliseconds: ms)
        case .failed(let reason, let ms):
            return SiteCheckStep(kind, .failed, reason, milliseconds: ms)
        }
    }

    static func isBlockAnswer(_ addresses: [String], sinkhole: String?) -> Bool {
        guard !addresses.isEmpty else { return true }
        return addresses.allSatisfy { text in
            if let sinkhole, text == sinkhole { return true }
            guard let address = IPAddress(text) else { return false }
            return address.bytes.allSatisfy { $0 == 0 }
        }
    }

    public static func connectStep(_ kind: SiteCheckStep.Kind, _ result: SiteConnect, otherPortWorks: Bool) -> SiteCheckStep {
        switch result {
        case .connected(let ms, _):
            return SiteCheckStep(kind, .passed, "Connected", milliseconds: ms)
        case .failed(let reason, let ms):
            return SiteCheckStep(kind, kind == .tcp80 && otherPortWorks ? .warning : .failed, reason, milliseconds: ms)
        }
    }

    public static func tlsStep(_ handshake: SiteHandshake, now: Date) -> SiteCheckStep {
        if let error = handshake.error { return SiteCheckStep(.tls, .failed, error, milliseconds: handshake.milliseconds) }
        var facts: [String] = []
        if let version = handshake.protocolVersion { facts.append(version) }
        if let subject = handshake.subject { facts.append("subject \(subject)") }
        if let issuer = handshake.issuer { facts.append("issuer \(issuer)") }
        if let end = handshake.notAfter { facts.append("expires \(end.formatted(.iso8601.year().month().day()))") }
        let summary = facts.joined(separator: ", ")
        let ms = handshake.milliseconds
        if let end = handshake.notAfter, end < now { return SiteCheckStep(.tls, .failed, "The certificate has expired: \(summary)", milliseconds: ms) }
        if let start = handshake.notBefore, start > now { return SiteCheckStep(.tls, .failed, "The certificate is not valid yet: \(summary)", milliseconds: ms) }
        if !handshake.nameMatches { return SiteCheckStep(.tls, .failed, "The certificate is for another name: \(summary)", milliseconds: ms) }
        if !handshake.isTrusted {
            return SiteCheckStep(.tls, .failed, "The certificate is not trusted (\(handshake.trustError ?? "unknown reason")): \(summary)", milliseconds: ms)
        }
        if let version = handshake.protocolVersion, version.hasPrefix("TLS 1.0") || version.hasPrefix("TLS 1.1") {
            return SiteCheckStep(.tls, .warning, "Old protocol version: \(summary)", milliseconds: ms)
        }
        if let end = handshake.notAfter, end < now.addingTimeInterval(14 * 86_400) {
            return SiteCheckStep(.tls, .warning, "The certificate expires within 14 days: \(summary)", milliseconds: ms)
        }
        return SiteCheckStep(.tls, .passed, summary, milliseconds: ms)
    }

    public static func routeStep(connect: SiteConnect?) -> SiteCheckStep {
        guard case .connected(_, let interface)? = connect else { return SiteCheckStep(.route, .skipped, "No connection was made") }
        guard let interface else { return SiteCheckStep(.route, .passed, "The interface is not known") }
        let tunnel = interface.hasPrefix("utun") || interface.hasPrefix("ipsec") || interface.hasPrefix("ppp")
        return SiteCheckStep(.route, .passed, tunnel ? "Through \(interface), a VPN or tunnel" : "Through \(interface)")
    }

    public static func conclusion(_ steps: [SiteCheckStep]) -> String {
        let ordered = steps.sorted { $0.kind.rawValue < $1.kind.rawValue }
        if let first = ordered.first(where: { $0.outcome == .failed }) {
            return "First problem: \(first.kind.title). \(first.detail)"
        }
        if let warning = ordered.first(where: { $0.outcome == .warning }) {
            return "Nothing failed. Worth a look: \(warning.kind.title). \(warning.detail)"
        }
        if ordered.allSatisfy({ $0.outcome == .skipped }) { return "Nothing could be tested." }
        return "Every step that could be tested passed. If the site still does not work, the problem is above the connection, in the site or the application."
    }

    public static func literalAddress(_ host: String) -> String? {
        let bare = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return IPAddress(bare) != nil ? bare : nil
    }

    public static func run(host: String, rules: [SiteVerdictLine], policy: SiteDNSPolicy, upstream: DNSUpstream?, sinkhole: String?,
                           probes: any SiteProbes, now: Date = Date(),
                           onStep: @Sendable (SiteCheckStep) -> Void = { _ in }) async -> SiteCheckReport {
        var steps: [SiteCheckStep] = []
        func add(_ step: SiteCheckStep) { steps.append(step); onStep(step) }
        add(rulesStep(rules))
        add(dnsProtectionStep(policy))
        var addresses: [String] = []
        if let literal = literalAddress(host) {
            addresses = [literal]
            add(SiteCheckStep(.systemDNS, .skipped, "An address needs no lookup"))
            add(SiteCheckStep(.encryptedDNS, .skipped, "An address needs no lookup"))
        } else {
            let system = await probes.systemLookup(host)
            let encrypted: SiteLookup?
            if let upstream { encrypted = await probes.encryptedLookup(host, via: upstream) } else { encrypted = nil }
            dnsSteps(system: system, encrypted: encrypted, sinkhole: sinkhole).forEach(add)
            if case .answered(let found, _) = system, !isBlockAnswer(found, sinkhole: sinkhole) { addresses = found }
        }
        guard let address = addresses.first(where: { IPAddress($0)?.isIPv4 == true }) ?? addresses.first else {
            for kind in [SiteCheckStep.Kind.tcp443, .tcp80, .tls, .route] { add(SiteCheckStep(kind, .skipped, "No address to connect to")) }
            return SiteCheckReport(steps: steps, conclusion: conclusion(steps))
        }
        let https = await probes.connect(to: address, port: 443)
        let http = await probes.connect(to: address, port: 80)
        let httpsWorks: Bool = { if case .connected = https { true } else { false } }()
        let httpWorks: Bool = { if case .connected = http { true } else { false } }()
        add(connectStep(.tcp443, https, otherPortWorks: httpWorks))
        add(connectStep(.tcp80, http, otherPortWorks: httpsWorks))
        if httpsWorks {
            add(tlsStep(await probes.handshake(to: address, serverName: host), now: now))
        } else {
            add(SiteCheckStep(.tls, .skipped, "Port 443 did not connect"))
        }
        add(routeStep(connect: httpsWorks ? https : httpWorks ? http : nil))
        return SiteCheckReport(steps: steps, conclusion: conclusion(steps))
    }
}
