import Foundation

struct AuditAnswer {
    enum Line: Int, CaseIterable { case filter, mode, incoming, blocklists, lock, anyServer, unanswered }

    enum Advice: UInt8 {
        case notEnforcing, silentAllow, incomingAllowed, noBlocklist, outdatedBlocklists, openRules, unanswered
        case cleartext, dnsTunnel, threat, beacon, riskyCountries, noRules, unresolved
    }

    struct Kind {
        let kind: SecurityAlertKind
        let points: Double
        let factor: UInt8
        let count: Int
        let blocked: Int
        let examples: [Int]
    }

    private(set) var points: [Line: (earned: Double, most: Double)] = [:]
    private(set) var isSyslogOpen = false
    private(set) var openRules: [AnyServerRule] = []
    private(set) var kinds: [Kind] = []
    private(set) var risky: [Int] = []
    private(set) var unresolved: [Int] = []
    private(set) var riskyPoints = 0.0, plus = 0.0, countedPlus = 0.0, minus = 0.0, countedMinus = 0.0, findingsPoints = 0.0
    private(set) var score = 0, postureScore = 0, findingsScore = 0
    private(set) var critical = 0, warning = 0, blockedFindings = 0, blockedAttempts = 0
    private(set) var counts: [SecurityAlertKind: Int] = [:]
    private(set) var advice: [(Advice, AuditRecommendation.Level)] = []

    init(_ posture: AuditPosture, _ alerts: [SecurityAlert], _ connections: [Connection]) {
        let rules = posture.rules.filter { $0.isEnabled && $0.action == .allow && $0.exceptionForBlocklistID == nil && $0.condition.server == .any }
        let answer = FindingCore.ask(.audit) {
            $0.posture(posture, openRules: rules)
            $0.list(alerts) { $0.raised($1) }
            $0.list(connections) { $0.audited($1) }
        }
        guard var block = answer else { return }
        let lines = block.list { ($0.double(), $0.double()) }
        points = Dictionary(uniqueKeysWithValues: zip(Line.allCases, lines))
        isSyslogOpen = block.flag()
        openRules = block.list { block in
            let rule = rules[block.count()], port = Int(block.number(UInt8.self)), weight = block.double(), program = Int(block.number(UInt8.self))
            let reasons = [[tr("any port"), tr("web port"), tr("a port other than 80 and 443")][port],
                           [nil, tr("every program"), tr("macOS background services"), tr("several programs"), tr("shared system helper"),
                            tr("command-line tool any script can use")][program]]
            return AnyServerRule(id: rule.id, title: rule.title(), weight: weight, reason: reasons.compactMap { $0 }.joined(separator: ", "))
        }.sorted { ($0.weight, $1.title) > ($1.weight, $0.title) }
        kinds = block.list { block in
            let kind = SecurityAlertKind(wireCode: block.number()), points = block.double(), factor = block.number(UInt8.self), count = block.count(), blocked = block.count()
            let examples = block.list { $0.count() }
            return kind.map { Kind(kind: $0, points: points, factor: factor, count: count, blocked: blocked, examples: examples) }
        }.compactMap { $0 }
        risky = block.list { $0.count() }
        riskyPoints = block.double(); plus = block.double(); countedPlus = block.double(); minus = block.double(); countedMinus = block.double()
        findingsPoints = block.double()
        score = Int(block.double()); postureScore = Int(block.double()); findingsScore = Int(block.double())
        critical = block.count(); warning = block.count(); blockedFindings = block.count(); blockedAttempts = block.count()
        let counted = block.list { (SecurityAlertKind(wireCode: $0.number()), $0.count()) }
        counts = Dictionary(uniqueKeysWithValues: counted.compactMap { kind, count in kind.map { ($0, count) } })
        unresolved = block.list { $0.count() }
        advice = block.list { block in
            let advice = Advice(rawValue: block.number()), level = block.number(UInt8.self)
            return advice.map { ($0, level == 0 ? .high : level == 1 ? .medium : .low) }
        }.compactMap { $0 }
    }
}

private extension RuleWire {
    mutating func posture(_ p: AuditPosture, openRules: [Rule]) {
        flag(p.isEnforcing); flag(p.lockdown)
        switch p.mode { case .alert: byte(0); case .silentAllow: byte(1); case .silentDeny: byte(2) }
        flag(p.incomingDefault == .deny)
        count(p.enabledBlocklists); count(p.staleBlocklistNames.count)
        flag(p.settingsLocked); count(p.unansweredAlerts)
        optionalText(p.syslogTransport == .tls ? nil : p.syslogHost)
        flag(p.rules.contains(where: \.isEnabled))
        list(openRules) { $0.open($1.condition) }
    }

    private mutating func open(_ condition: RuleCondition) {
        switch condition.port { case .any: byte(0); case .single(80), .single(443): byte(1); default: byte(2) }
        var program: AppRef?
        switch condition.app {
        case .any: byte(0)
        case .appleServices: byte(1)
        case .group, .tag, .developer: byte(2)
        case .app(let ref): byte(3); program = ref
        }
        flag(program.map(AuditPostureEngine.isShared) ?? false)
        flag(program?.bundleID != nil)
        optionalText(program?.path)
    }

    mutating func audited(_ c: Connection) {
        let endpoint = c.endpoint
        let isWatched = endpoint.geo.map { SecurityAlertEngine.watchlistCountries.contains($0.countryCode) } ?? false
            && !SharedInfrastructure.isCloudEdgeHost(endpoint.host)
        text(c.app.name); text(endpoint.displayHost)
        byte((c.direction == .outgoing ? 1 : 0) | (endpoint.isLocalForScores ? 2 : 0) | (endpoint.host != nil ? 4 : 0) | (isWatched ? 8 : 0))
        count(c.connectionCount); count(c.attemptsRefused)
    }
}

extension Endpoint {
    var isLocalForScores: Bool { geo?.isLocal == true || onLocalSubnet == true }
}
