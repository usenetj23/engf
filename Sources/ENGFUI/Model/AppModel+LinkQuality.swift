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
            auditLog?.append("route switch", "\(change.ruleID.uuidString) \(from) to \(to), \(primary) \(Localization.inEnglish { Self.linkText(basis) })")
        }
        pushConfiguration()
    }

    static func linkText(_ summary: LinkSummary) -> String {
        guard summary.count > 0 else { return tr("not measured") }
        let loss = Int(summary.lossPercent.rounded())
        guard let latency = summary.latencyMilliseconds else { return tr("no answer, loss \(loss) percent") }
        return tr("latency \(Int(latency.rounded())) ms, loss \(loss) percent")
    }

    func linkQualityDescription(of rule: Rule) -> (state: String, detail: String)? {
        guard case .interface(let primary)? = rule.routeVia, let fallback = rule.linkFallback else { return nil }
        guard let status = linkQuality.statuses[rule.id] else {
            return (tr("Not watched"), settings.routingEnabled ? tr("Probing starts when the rule is enabled") : tr("Routing is off"))
        }
        let using = status.state == .primary ? tr("Primary, \(primary)") : tr("Fallback, \(fallback.interface)")
        var detail = "\(primary): \(Self.linkText(status.primary))"
        if status.state == .fallback || status.alternative.count > 0 { detail += "\n\(fallback.interface): \(Self.linkText(status.alternative))" }
        if let since = status.since { detail += "\n" + tr("Since \(since.formatted(date: .omitted, time: .standard))") }
        return (using, detail)
    }
}
