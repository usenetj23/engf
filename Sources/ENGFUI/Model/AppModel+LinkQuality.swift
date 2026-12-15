import Foundation
import ENGFCore

extension AppModel {
    func syncLinkWatches() {
        linkQuality.onChange = { [weak self] changes in self?.linkSwitched(changes) }
        let watches = settings.routingEnabled && filterEnabled ? LinkWatch.watches(in: enforcedRules) : []
        linkQuality.watch(watches, now: clock())
    }

    private func linkSwitched(_ changes: [LinkChange]) {
        for change in changes {
            guard let rule = rules.first(where: { $0.id == change.ruleID }), case .interface(let primary)? = rule.routeVia,
                  let fallback = rule.routeFallback else { continue }
            let (from, to) = change.to == .fallback ? (primary, fallback.interface) : (fallback.interface, primary)
            let basis = change.status.primary
            auditLog?.append("route switch", "\(change.ruleID.uuidString) \(from) to \(to), \(primary) \(Self.linkText(basis))")
        }
        pushConfiguration()
    }

    static func linkText(_ summary: LinkSummary) -> String {
        guard summary.count > 0 else { return "not measured" }
        let loss = "loss \(Int(summary.lossPercent.rounded())) percent"
        guard let latency = summary.latencyMilliseconds else { return "no answer, \(loss)" }
        return "latency \(Int(latency.rounded())) ms, \(loss)"
    }

    func linkQualityDescription(of rule: Rule) -> (state: String, detail: String)? {
        guard case .interface(let primary)? = rule.routeVia, let fallback = rule.linkFallback else { return nil }
        guard let status = linkQuality.statuses[rule.id] else {
            return ("Not watched", settings.routingEnabled ? "Probing starts when the rule is enabled" : "Routing is off")
        }
        let using = status.state == .primary ? "Primary, \(primary)" : "Fallback, \(fallback.interface)"
        var detail = "\(primary): \(Self.linkText(status.primary))"
        if status.state == .fallback || status.alternative.count > 0 { detail += "\n\(fallback.interface): \(Self.linkText(status.alternative))" }
        if let since = status.since { detail += "\nSince \(since.formatted(date: .omitted, time: .standard))" }
        return (using, detail)
    }
}
