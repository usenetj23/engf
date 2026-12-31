import ENGFRust
import Foundation

public struct ConnectionAdvisor: Sendable {
    public struct Signals: Sendable, Equatable {
        public var threat: ThreatIntelVerdict.Status?
        public var threatIsShared: Bool
        public var tracker: String?
        public var trackerIsNeeded: Bool
        public var looksGenerated: Bool
        public var isSigned: Bool
        public var isSuspiciousPort: Bool

        public init(threat: ThreatIntelVerdict.Status? = nil, threatIsShared: Bool = false, tracker: String? = nil, trackerIsNeeded: Bool = false,
                    looksGenerated: Bool = false, isSigned: Bool = true, isSuspiciousPort: Bool = false) {
            self.threat = threat; self.threatIsShared = threatIsShared; self.tracker = tracker; self.trackerIsNeeded = trackerIsNeeded
            self.looksGenerated = looksGenerated; self.isSigned = isSigned; self.isSuspiciousPort = isSuspiciousPort
        }
    }

    public struct Advice: Sendable, Equatable {
        public var recommendation: RuleAction?
        public var confidence: Double
        public var reasons: [String]

        public static let none = Advice(recommendation: nil, confidence: 0, reasons: [])
    }

    private let rules: [Rule]

    public init(rules: [Rule]) {
        self.rules = rules.filter { $0.action != .ask && $0.action != .pass && !$0.name.hasPrefix(ConfigurationUsage.autoBlockNamePrefix) }
    }

    private enum Reason: UInt8 {
        case domain, program, port, malicious, suspicious, neededTracker, tracker, generated, unsigned, backdoorPort
    }

    public func advise(_ request: ConnectionRequest, signals: Signals) -> Advice {
        var wire = RuleWire()
        wire.list(rules) { $0.answered($1) }
        wire.program(request.app.bundleID, request.app.path, request.app.name)
        wire.optionalText(request.host.flatMap { IPAddress($0) == nil ? DomainName.normalize($0) : nil })
        wire.number(request.port)
        switch signals.threat { case .malicious: wire.byte(1); case .suspicious: wire.byte(2); case .clean, .error, nil: wire.byte(0) }
        wire.byte(signals.tracker == nil ? 0 : signals.trackerIsNeeded ? 2 : 1)
        wire.flag(signals.looksGenerated); wire.flag(signals.isSigned); wire.flag(signals.isSuspiciousPort)
        let suffixes = DomainName.installedList.withLock { $0 }
        guard var block = wire.read({ engf_findings_advice($0, $1, suffixes.rules).map { PcapBlock($0) } }) else { return .none }

        let action = block.number(UInt8.self), confidence = block.double(), domain = block.optional { $0.text() }
        let reasons = block.list { block in
            let reason = Reason(rawValue: block.number()), allowed = block.count(), denied = block.count()
            return reason.map { sentence($0, request, tracker: signals.tracker ?? "", domain: domain ?? "", allowed: allowed, denied: denied) }
        }.compactMap { $0 }
        let shared = signals.threatIsShared ? [tr("The address has a bad reputation, but many sites share it")] : []
        return Advice(recommendation: action == 2 ? .deny : action == 1 ? .allow : nil, confidence: confidence, reasons: shared + reasons)
    }

    private func sentence(_ reason: Reason, _ request: ConnectionRequest, tracker: String, domain: String, allowed: Int, denied: Int) -> String {
        func learned(_ subject: String) -> String {
            denied > allowed ? tr("You denied \(subject) in \(denied) rules") : tr("You allowed \(subject) in \(allowed) rules")
        }
        return switch reason {
        case .domain: learned(domain)
        case .program: learned(request.app.name)
        case .port: learned(tr("port \(String(request.port))"))
        case .malicious: tr("The address has a malicious reputation")
        case .suspicious: tr("The address has a suspicious reputation")
        case .neededTracker: tr("\(tracker) is a service apps need")
        case .tracker: tr("\(tracker) is a known tracker")
        case .generated: tr("The host name looks machine generated")
        case .unsigned: tr("The program is not signed")
        case .backdoorPort: tr("The port is one backdoors have used")
        }
    }
}

private extension RuleWire {
    mutating func program(_ bundleID: String?, _ path: String?, _ name: String) {
        optionalText(bundleID); optionalText(path); text(name)
    }

    mutating func answered(_ rule: Rule) {
        flag(rule.action == .deny)
        var program: AppRef?
        if case .app(let ref) = rule.condition.app { program = ref }
        optional(program) { $0.program($1.bundleID, $1.path, $1.name) }
        switch rule.condition.server {
        case .host(let name), .domain(let name): optionalText(DomainName.normalize(name))
        case .any, .cidr, .group, .network, .regex, .unsupported: optionalText(nil)
        }
        var port: UInt16?
        if case .single(let number) = rule.condition.port { port = number }
        optional(port) { $0.number($1) }
    }
}
