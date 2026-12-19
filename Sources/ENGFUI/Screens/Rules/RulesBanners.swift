import ENGFCore
import SwiftUI

extension RulesScreen {
    @ViewBuilder
    func banners(suggestions: [UUID: RuleSuggestionKind], unapprovedCount: Int) -> some View {
        denyAllBanner
        if !suggestions.isEmpty {
            RulesBanner(symbol: "exclamationmark.triangle.fill", tint: Theme.attention, text: Self.suggestionSummary(suggestions)) {
                Button("Review…", action: openTidyUp)
            }
        }
        if unapprovedCount > 0 {
            RulesBanner(symbol: "hand.raised.fill", tint: Theme.attention,
                        text: "\(unapprovedCount) \(unapprovedCount == 1 ? "rule was" : "rules were") created from an alert answer and await your review. They still apply until you approve or delete them.") {
                Button("Approve All") { model.approveAllUnapproved() }
            }
        }
        vpnBanner
        if model.monitorOnly {
            RulesBanner(symbol: "eye.fill", tint: Theme.accent, shade: 0.10,
                        text: "Monitoring mode (IDS): rules are evaluated and matched, but no connection is blocked. Use the Allow control on a connection in the Network Monitor to make a rule for it.") {
                EmptyView()
            }
        }
    }

    @ViewBuilder
    private var denyAllBanner: some View {
        if let rule = model.rule(id: model.denyAllRuleID) {
            RulesBanner(symbol: "bell.slash.fill", tint: Theme.attention,
                        text: "“\(model.ruleTitle(rule))” denies every connection that no other rule matches, so Alert mode never asks about a new connection.") {
                Button("Show Rule") {
                    model.selectedRuleID = rule.id
                    showInspector = true
                }
            }
        }
    }

    @ViewBuilder
    private var vpnBanner: some View {
        let dismissed = dismissedVPNsText.split(separator: "\n").map(String.init)
        if let vpn = model.vpnServersWithoutRules.first(where: { !dismissed.contains($0.server) }) {
            RulesBanner(symbol: "network.badge.shield.half.filled", tint: Theme.accent, shade: 0.10,
                        text: "No rule lets the VPN “\(vpn.name)” reach \(vpn.server) (UDP \(vpn.ports.map(String.init).joined(separator: ", "))).") {
                Button("Not Now") { dismissedVPNsText = (dismissed + [vpn.server]).joined(separator: "\n") }
                Button("Add Rules") { model.addRules(for: vpn) }
            }
        }
    }

    static func suggestionSummary(_ suggestions: [UUID: RuleSuggestionKind]) -> String {
        let kinds = Array(suggestions.values)
        let parts: [String] = [RuleSuggestionKind.redundant, .appMissing, .unused].compactMap { kind in
            let count = kinds.count { $0 == kind }
            guard count > 0 else { return nil }
            if kind == .redundant { return countedNoun(count, "redundant rule", "redundant rules") }
            return countedNoun(count, "rule", "rules") + " " + kind.pluralSummary
        }
        return countedNoun(suggestions.count, "suggestion", "suggestions") + ": " + parts.joined(separator: ", ")
            + ". Nothing changes until you decide."
    }
}

private struct RulesBanner<Actions: View>: View {
    let symbol: String
    let tint: Color
    var shade = 0.12
    let text: String
    @ViewBuilder let actions: Actions

    var body: some View {
        HStack(spacing: Theme.Spacing.m) {
            Image(systemName: symbol).foregroundStyle(tint).accessibilityHidden(true)
            Text(text).font(.callout).frame(maxWidth: .infinity, alignment: .leading)
            actions
        }
        .padding(EdgeInsets(top: Theme.Spacing.s, leading: Theme.Spacing.m, bottom: Theme.Spacing.s, trailing: Theme.Spacing.m))
        .background(tint.opacity(shade), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
        .padding(EdgeInsets(top: Theme.Spacing.s, leading: Theme.Spacing.s, bottom: 0, trailing: Theme.Spacing.s))
        .accessibilityElement(children: .contain)
    }
}
