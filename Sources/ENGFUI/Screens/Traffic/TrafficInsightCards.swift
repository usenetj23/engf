import SwiftUI
import ENGFCore

struct InsightCards: View {
    let score: PrivacyScore?
    @State private var width: CGFloat = 1_000

    var body: some View {
        Group {
            if width >= 900, let score {
                HStack(alignment: .top, spacing: Theme.Spacing.l) {
                    PrivacyScoreCard(score: score).frame(maxWidth: .infinity)
                    LanDevicesCard().frame(maxWidth: .infinity)
                }
                .cardsOfOneHeight()
            } else {
                VStack(alignment: .leading, spacing: Theme.Spacing.l) {
                    if let score { PrivacyScoreCard(score: score) }
                    LanDevicesCard()
                }
            }
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width = $0 }
    }
}

struct PrivacyScoreCard: View {
    @Environment(AppModel.self) private var model
    let score: PrivacyScore
    @State private var open: Set<Int> = []

    private var color: Color {
        score.score >= 80 ? Theme.allowed : score.score >= 60 ? Theme.allowed.opacity(0.7)
            : score.score >= 40 ? Theme.attention : Theme.denied
    }

    var body: some View {
        SectionCard(tr("Privacy Score"), symbol: "hand.raised.fill", accessory: {
            TagLabel("\(score.grade), \(score.label)", tone: score.score >= 60 ? .success : score.score >= 40 ? .warning : .danger)
        }) {
            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .top, spacing: Theme.Spacing.l) { ring; reasons.frame(minWidth: 260) }
                    VStack(alignment: .leading, spacing: Theme.Spacing.m) { ring.frame(maxWidth: .infinity); reasons }
                }
                Text(tr("Computed locally from your last 24 hours of connections. Nothing is sent anywhere."))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .collapsible(key: "Privacy Score")
    }

    private var ring: some View {
        RingGauge(rings: [.init(share: Double(score.score) / 100, color: color)]) {
            VStack(spacing: 0) {
                Text("\(score.score)").font(.egStat)
                Text(tr("of 100")).font(.caption).foregroundStyle(.secondary)
            }
        }
        .frame(width: 104)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(tr("Privacy score \(score.score) of 100"))
    }

    @ViewBuilder private var reasons: some View {
        if score.factors.isEmpty {
            Label(tr("Nothing reduced your score in the last 24 hours."), systemImage: "checkmark.circle")
                .font(.callout).foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                ForEach(Array(score.factors.enumerated()), id: \.offset) { index, factor in
                    factorRow(factor, index: index)
                }
            }
        }
    }

    @ViewBuilder private func factorRow(_ factor: PrivacyScore.Factor, index: Int) -> some View {
        let isOpen = open.contains(index)
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Button {
                if isOpen { open.remove(index) } else { open.insert(index) }
            } label: {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                    Image(systemName: factor.bad ? "minus.circle.fill" : "plus.circle.fill")
                        .foregroundStyle(factor.bad ? Theme.attention : Theme.allowed)
                    Text(shown(factor.text)).font(.callout).fixedSize(horizontal: false, vertical: true)
                    if factor.penalty > 0 {
                        Text(tr("\u{2212}\(factor.penalty)")).font(.caption).foregroundStyle(.secondary).tabularNumbers()
                    }
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.right").font(.caption2.weight(.semibold)).foregroundStyle(.tertiary)
                        .rotationEffect(.degrees(isOpen ? 90 : 0))
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(isOpen ? tr("\(shown(factor.text)), expanded") : tr("\(shown(factor.text)), collapsed"))
            if isOpen {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    if !factor.rule.isEmpty { Text(shown(factor.rule)).font(.caption).foregroundStyle(.secondary) }
                    ForEach(factor.examples, id: \.self) { example in
                        Text(example).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(2).textSelection(.enabled)
                    }
                    if let source = factor.source, let target = Self.target(source) {
                        Button(target.title, systemImage: "arrow.right.circle") { model.navigate(to: target.route) }
                            .controlSize(.small)
                    }
                }
                .padding(.leading, 22)
            }
        }
    }

    static func target(_ source: PrivacyScore.Source) -> (route: Route, title: String)? {
        switch source {
        case .trackers: (.trackers, tr("Show Tracker Rules"))
        case .beaconing, .suspiciousPorts: (.detections, tr("Show Detections"))
        case .criticalAlerts, .warnings: (.alerts, tr("Show Alerts"))
        case .encryptedTraffic: (.networkMonitor, tr("Show Network Monitor"))
        }
    }
}
