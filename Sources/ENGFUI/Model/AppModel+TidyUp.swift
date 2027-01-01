import AppKit
import ENGFCore

enum TidyStep: Equatable {
    case delete, turnOff, review, moveUp, pin, dropPriority

    var title: String {
        switch self {
        case .delete: tr("Delete the rule")
        case .turnOff: tr("Turn the rule off")
        case .review: tr("Check the new version, then update the rule")
        case .moveUp: tr("Move the rule higher, or delete it")
        case .pin: tr("Pin the rule to the program, or turn it off")
        case .dropPriority: tr("Remove the priority")
        }
    }
}

extension AppModel {
    public static let tidyUpWindowID = "tidy-up"
    static let tidyDestinationLimit = 5
    static let endedRulesLimit = 30

    func keepEnded(_ removed: [Rule]) {
        let kept = removed.filter { $0.lifetime != .forever }
        guard !kept.isEmpty else { return }
        let ids = Set(kept.map(\.id))
        endedRules = Array((kept + endedRules.filter { !ids.contains($0.id) }).prefix(Self.endedRulesLimit))
        persistEndedRules()
    }

    public func restoreEndedRule(_ id: UUID, for duration: TimeInterval? = nil) {
        guard var rule = endedRules.first(where: { $0.id == id }) else { return }
        rule.id = UUID()
        rule.lifetime = duration.map { .until(clock().addingTimeInterval($0)) } ?? .forever
        rule.matchCount = 0
        rule.lastMatchedAt = nil
        rule.createdAt = clock()
        guard addRule(rule) != nil else { return }
        forgetEndedRule(id)
    }

    public func forgetEndedRule(_ id: UUID) {
        endedRules.removeAll { $0.id == id }
        persistEndedRules()
    }

    private func persistEndedRules() {
        guard let data = try? JSONEncoder().encode(endedRules) else { return }
        persist(.setting(StoreKey.endedRules, String(decoding: data, as: UTF8.self)))
    }

    func canPin(_ rule: Rule) -> Bool {
        guard case .app(let ref) = rule.condition.app, let path = ref.path, !VersionedPath.isPattern(path) else { return false }
        _ = codeHashRevision
        return codeHashCache.answer(for: path)?.isEmpty == false
    }

    func tidyStep(for kind: RuleSuggestionKind) -> TidyStep {
        switch kind {
        case .redundant, .appMissing: .delete
        case .unreachable: .moveUp
        case .unused: .turnOff
        case .programChanged: .review
        case .noIdentityCheck: .pin
        case .idlePriority: .dropPriority
        }
    }

    func tidyAdvice(for rule: Rule) -> ConnectionAdvisor.Advice {
        let host: String?
        switch rule.condition.server {
        case .host(let name), .domain(let name): host = name
        case .any, .cidr, .group, .network, .regex, .unsupported: host = nil
        }
        var ref: AppRef?
        if case .app(let found) = rule.condition.app { ref = found }
        guard ref != nil || host != nil else { return .none }

        var port: UInt16 = 0
        if case .single(let number) = rule.condition.port { port = number }
        let seen = ref?.path.flatMap { path in connections.first { $0.app.path == path }?.app.signing }
        let signing = seen ?? CodeSigning(kind: .developerID)
        let app = AppIdentity(name: ref?.name ?? tr("Any app"), bundleID: ref?.bundleID, path: ref?.path ?? "", signing: signing)
        let tracker = trackerCatalog.match(host: host)
        let signals = ConnectionAdvisor.Signals(
            tracker: tracker.flatMap { $0.isListed || $0.tracker.isNeeded ? "\($0.tracker.name) (\($0.tracker.company))" : nil },
            trackerIsNeeded: tracker?.tracker.isNeeded ?? false,
            looksGenerated: host.flatMap(DGADetector.score(host:)) != nil,
            isSigned: ref?.identifyBy == .signature || signing.isVerified,
            isSuspiciousPort: SecurityAlertEngine.suspiciousPorts[port] != nil)
        let others = rules.filter { $0.id != rule.id && $0.condition != rule.condition }
        let request = ConnectionRequest(app: app, endpoint: Endpoint(host: host, ip: "", port: port, transport: .tcp),
                                        direction: .outgoing, interface: .wifi)
        return ConnectionAdvisor(rules: others).advise(request, signals: signals)
    }

    func connectionsDecided(by id: UUID) -> [Connection] {
        connections.filter { $0.verdict.source == .rule(id) }.sorted { $0.lastSeen > $1.lastSeen }
    }

    nonisolated static func isAppInstalled(_ ref: AppRef) -> Bool {
        if RuleAnalyzer.defaultAppInstalled(ref) { return true }
        guard ref.identifyBy == .signature, let bundleID = ref.bundleID,
              let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) else { return false }
        return FileManager.default.fileExists(atPath: url.path)
    }

    func isInstalled(_ ref: AppRef) -> Bool { appInstalled(ref) }

    func ruleFacts(_ rule: Rule, finding: RuleSuggestion) -> String {
        var lines = ["Rule: \(ruleSentence(rule))", "Finding: \(finding.kind.tag)"]
        if case .app(let ref) = rule.condition.app {
            lines.append("App: \(Self.oneLine(ref.name))" + (ref.bundleID.map { " (\($0))" } ?? ""))
        }
        lines.append("Port: \(rule.condition.port.title), protocol: \(rule.condition.transport.title), direction: \(rule.condition.direction.title)")
        lines.append("Matched \(rule.matchCount) times" + (rule.lastMatchedAt.map { ", last on \(Formatting.shortDate($0))" } ?? ""))
        if let cover = self.rule(id: finding.coveredBy) { lines.append("Covered by: \(ruleSentence(cover))") }
        let hosts = Array(Set(connectionsDecided(by: rule.id).map(\.endpoint.displayHost))).sorted().prefix(Self.tidyDestinationLimit)
        if !hosts.isEmpty { lines.append("Recent destinations: \(hosts.joined(separator: ", "))") }
        return lines.joined(separator: "\n")
    }

    func tidyAIID(for rule: Rule) -> String { "rule:\(rule.id.uuidString)" }

    func askAIAbout(rule: Rule, finding: RuleSuggestion) {
        askAI(id: tidyAIID(for: rule), facts: ruleFacts(rule, finding: finding), system: """
            You are a security assistant inside eNGF, a personal firewall. The user is tidying firewall rules. \
            In two or three short sentences say what the program and destination most likely are, whether the \
            rule still looks needed, and whether to delete it, turn it off or keep it. Plain language, no \
            preamble, no lists.
            """ + "\n" + Self.ruleVerdictLine)
    }

    func showInRules(_ id: UUID) {
        rulesScope = .all
        select(.rules)
        selectedRuleID = id
        windowOpener?()
    }
}
