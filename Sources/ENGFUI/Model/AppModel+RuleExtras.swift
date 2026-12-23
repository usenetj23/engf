import Foundation
import ENGFCore

extension AppModel {
    private static let captureSeconds = 30
    private static let alertInterval: TimeInterval = 60
    private static let captureInterval: TimeInterval = 3600
    private static let soundInterval: TimeInterval = 3

    func runExtras(for c: Connection) {
        guard rules.contains(where: { $0.extras?.isEmpty == false }) else { return }
        let request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
        let configuration = engineConfiguration
        let engine = (evaluator as? CachedRuleEvaluator)?.engine(for: configuration) ?? RuleEngine(configuration)
        for rule in engine.extraRules(for: request, now: isLateReport(c) ? c.lastSeen : clock()) {
            guard let extras = rule.extras else { continue }
            if rule.action == .pass { countMatch(of: rule.id, at: c.lastSeen) }
            if let id = extras.hostGroupID { addServer(of: c, toHostGroup: id) }
            if let id = extras.appGroupID { addApp(of: c, toGroup: id) }
            guard !isLateReport(c) else { continue }
            if extras.alert { postAlert(for: rule, connection: c) }
            if let name = extras.sound, isDue("sound|\(rule.id)", every: Self.soundInterval) { ruleSound(name) }
            if extras.capture { capture(c, for: rule) }
        }
    }

    private func addServer(of c: Connection, toHostGroup id: UUID) {
        guard var group = hostGroups.first(where: { $0.id == id }), group.kind == .group, group.entries.count < HostGroup.maxEntries else { return }
        let entry = (c.direction == .incoming ? c.endpoint.ip : c.endpoint.host ?? c.endpoint.ip).lowercased()
        guard IPAddress(entry)?.isLoopback != true, !group.entries.contains(entry), HostGroup.isValid(entry) else { return }
        group.entries.append(entry)
        updateHostGroup(group, by: .app)
    }

    private func addApp(of c: Connection, toGroup id: UUID) {
        guard var group = appGroups.first(where: { $0.id == id }), !group.contains(c.app) else { return }
        group.members.append(c.app.ref())
        updateAppGroup(group, by: .app)
    }

    private func postAlert(for rule: Rule, connection c: Connection) {
        guard isDue("alert|\(rule.id)|\(c.app.name)|\(c.endpoint.displayHost)", every: Self.alertInterval) else { return }
        SystemNotifier.post(title: ruleTitle(rule), body: "\(c.app.name): \(c.endpoint.displayHost), port \(c.servicePort)", category: "threat")
    }

    private func capture(_ c: Connection, for rule: Rule) {
        guard captures.activeID == nil, !c.endpoint.ip.isEmpty,
              isDue("capture|\(rule.id)|\(c.endpoint.ip)", every: Self.captureInterval) else { return }
        let spec = CaptureSpec(seconds: Self.captureSeconds, hosts: .init(values: c.endpoint.ip))
        do { try captures.start(spec) }
        catch { lastError = ModelError(title: "Can’t capture \(c.endpoint.displayHost)", message: error.localizedDescription) }
    }

    private func isDue(_ key: String, every interval: TimeInterval) -> Bool {
        let now = clock()
        if let last = extraRuns[key], now.timeIntervalSince(last) < interval { return false }
        if extraRuns[key] == nil, extraRuns.count >= Self.maximumExtraRuns { pruneExtraRuns(now: now) }
        extraRuns[key] = now
        return true
    }

    static let maximumExtraRuns = 5_000

    func pruneExtraRuns(now: Date) {
        let longest = max(Self.alertInterval, Self.captureInterval, Self.soundInterval)
        extraRuns = extraRuns.filter { now.timeIntervalSince($0.value) < longest }
        guard extraRuns.count >= Self.maximumExtraRuns else { return }
        let oldest = extraRuns.sorted { $0.value < $1.value }.prefix(Self.maximumExtraRuns / 4).map(\.key)
        for key in oldest { extraRuns[key] = nil }
    }
}
