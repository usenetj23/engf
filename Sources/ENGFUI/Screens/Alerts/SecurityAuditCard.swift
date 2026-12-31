import SwiftUI
import ENGFCore

struct SecurityAuditCard: View {
    @Environment(AppModel.self) private var model
    let audit: SecurityAudit
    @State private var showAllRules = false

    private static let ruleLimit = 12

    var body: some View {
        SectionCard(tr("Security Audit"), symbol: "checkmark.shield.fill", accessory: {
            Text(tr("last 24 h")).font(.caption).foregroundStyle(.secondary)
        }) {
            HStack(alignment: .top, spacing: Theme.Spacing.l) {
                VStack(spacing: Theme.Spacing.xxs) {
                    RingGauge(rings: [.init(share: Double(audit.score) / 100, color: audit.score >= 75 ? Theme.allowed : audit.score >= 45 ? Theme.attention : Theme.denied)]) {
                        VStack(spacing: 0) {
                            Text("\(audit.score)").font(.egStat)
                            Text(tr("of 100")).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .frame(width: 104)
                    Text(tr("protection \(audit.postureScore) of 85"))
                        .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                    Text(tr("findings \(AuditFormat.signed(Double(audit.findingsScore)))"))
                        .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                }
                .help(tr("Score is protection (0 to 85) plus findings (minus 40 to plus 15), between 0 and 100."))
                VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                    lineGroup(tr("Protection"), lines: audit.posture, showMax: true)
                    lineGroup(tr("Findings"), lines: audit.findings, showMax: false)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            ThisMacSection()
            if !audit.anyServerRules.isEmpty {
                Divider()
                anyServerRules
            }
            if !audit.recommendations.isEmpty {
                Divider()
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    ForEach(Array(audit.recommendations.enumerated()), id: \.offset) { _, rec in
                        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                            TagLabel(rec.level == .high ? tr("HIGH") : rec.level == .medium ? tr("MEDIUM") : tr("LOW"),
                                     tone: rec.level == .high ? .danger : rec.level == .medium ? .warning : .info)
                            Text(shown(rec.text)).font(.callout).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
            if model.aiConfigured { aiPlan }
        }
    }

    private func lineGroup(_ title: String, lines: [AuditLine], showMax: Bool) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text(title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            if lines.isEmpty {
                Text(tr("Nothing to count")).font(.callout).foregroundStyle(.secondary)
            }
            ForEach(lines) { line in
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                    if line.id == AuditPostureEngine.rulesToReviewID {
                        Button(shown(line.title)) { model.openWindow(id: AppModel.tidyUpWindowID) }
                            .buttonStyle(.link).font(.callout)
                            .help(tr("Open Tidy Up"))
                    } else if line.id.hasPrefix("kind-") {
                        Button(shown(line.title)) { model.searchText = line.title }
                            .buttonStyle(.link).font(.callout)
                            .help(tr("Show these findings in the list below"))
                    } else {
                        Text(shown(line.title)).font(.callout.weight(line.id == "findings-total" ? .semibold : .regular))
                    }
                    Text(shown(line.detail)).font(.callout).foregroundStyle(.secondary)
                    Spacer(minLength: Theme.Spacing.s)
                    if showMax && line.maxPoints == 0 {
                        Text(tr("Info")).font(.callout).foregroundStyle(.secondary)
                    } else {
                        Text(showMax ? tr("\(Int(line.points)) of \(Int(line.maxPoints))") : AuditFormat.signed(line.points))
                            .font(.callout).tabularNumbers()
                            .foregroundStyle(showMax ? (line.points >= line.maxPoints ? Theme.allowed : line.points > 0 ? Theme.attention : Theme.denied)
                                                     : (line.points > 0 ? Theme.allowed : line.points < 0 ? Theme.denied : Color.secondary))
                    }
                }
                .help(AuditFormat.help(line))
            }
        }
    }

    private var anyServerRules: some View {
        let rules = showAllRules ? audit.anyServerRules : Array(audit.anyServerRules.prefix(Self.ruleLimit))
        return VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text(tr("Rules allowing any server")).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            ForEach(rules) { rule in
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                    Text(rule.title).font(.callout).lineLimit(1).truncationMode(.middle)
                    Text(shown(rule.reason)).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                    Spacer(minLength: Theme.Spacing.s)
                    Text(AuditFormat.number(rule.weight)).font(.callout).tabularNumbers()
                        .help(tr("What this rule adds to the exposure of the line above"))
                    Button(tr("Show rule")) { model.showRule(rule.id) }
                        .controlSize(.small)
                        .help(tr("Open this rule in Rules"))
                }
            }
            if audit.anyServerRules.count > Self.ruleLimit {
                Button(showAllRules ? tr("Show fewer") : tr("Show all \(audit.anyServerRules.count)")) { showAllRules.toggle() }
                    .controlSize(.small)
            }
        }
    }

    @ViewBuilder private var aiPlan: some View {
        Divider()
        if model.aiBusy(for: "security-audit") {
            HStack(spacing: Theme.Spacing.s) {
                ProgressView().controlSize(.small)
                Text(tr("Asking the model for a plan…")).font(.caption).foregroundStyle(.secondary)
            }
        } else if let plan = model.aiExplanation(for: "security-audit") {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text(plan).font(.callout).fixedSize(horizontal: false, vertical: true)
                Button(tr("Ask again")) { model.clearAIExplanation(for: "security-audit"); model.askAIForAudit() }
                    .controlSize(.small)
            }
        } else {
            Button(tr("Ask AI for a plan"), systemImage: "sparkles") { model.askAIForAudit() }
                .controlSize(.small)
                .help(tr("The local model ranks these findings and suggests next steps"))
        }
    }
}

enum AuditFormat {
    static func number(_ x: Double) -> String { x.rounded() == x ? String(Int(x)) : Formatting.decimal(x, digits: 1) }
    static func signed(_ x: Double) -> String { x > 0 ? "+" + number(x) : number(x) }
    static func help(_ line: AuditLine) -> String {
        line.examples.isEmpty ? shown(line.rule) : shown(line.rule) + "\n" + line.examples.map { shown($0) }.joined(separator: ", ")
    }
}
