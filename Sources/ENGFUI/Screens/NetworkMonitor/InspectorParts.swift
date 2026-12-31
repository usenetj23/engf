import SwiftUI
import AppKit
import ENGFCore

struct InspectorHeading<Picture: View>: View {
    let caption: String
    let name: String
    var detail: String?
    var detailIsSelectable = false
    @ViewBuilder let picture: Picture

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.m) {
            picture
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text(caption)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(name)
                    .font(.headline)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                if let detail {
                    let line = Text(detail).font(.caption).foregroundStyle(.secondary).tabularNumbers()
                    if detailIsSelectable { line.textSelection(.enabled) } else { line }
                }
            }
        }
    }
}

struct InspectorSymbol: View {
    let name: String
    static let side: CGFloat = 40

    var body: some View {
        Image(systemName: name)
            .font(.title2)
            .foregroundStyle(.secondary)
            .frame(width: Self.side, height: Self.side)
    }
}

struct TrafficSection: View {
    let received: UInt64, sent: UInt64

    var body: some View {
        let scale = Double(max(received, sent, 1))
        Section(tr("Traffic")) {
            ByteMeter(title: tr("Received"), bytes: received, scale: scale, tint: Theme.incoming)
            ByteMeter(title: tr("Sent"), bytes: sent, scale: scale, tint: Theme.outgoing)
        }
    }
}

private struct ByteMeter: View {
    let title: String
    let bytes: UInt64
    let scale: Double
    let tint: Color

    var body: some View {
        VStack(spacing: Theme.Spacing.xs) {
            HStack {
                Text(title)
                    .foregroundStyle(.secondary)
                Spacer()
                Text(Formatting.bytes(bytes))
                    .fontWeight(.semibold)
                    .tabularNumbers()
            }
            .font(.callout)
            MeterBar(value: Double(bytes), total: scale, color: tint)
        }
        .accessibilityElement(children: .combine)
    }
}

struct ProcessSection: View {
    let app: AppIdentity
    let pid: Int32?
    var chain: [String] = []

    private var isSigned: Bool { app.signing.isVerified }

    var body: some View {
        Section(tr("Process")) {
            Text(app.path)
                .font(.egMonoSmall)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                Image(systemName: isSigned ? "checkmark.shield.fill" : "exclamationmark.shield")
                    .foregroundStyle(isSigned ? Theme.allowed : Theme.attention)
                    .accessibilityHidden(true)
                Text(app.signingSummary).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            if let helper = app.helperName { LabeledContent(tr("Helper"), value: helper) }
            if let pid { LabeledContent(tr("Process ID"), value: "\(pid)").tabularNumbers() }
            if !chain.isEmpty { LabeledContent(tr("Started From")) { ProcessChainText(paths: chain).textSelection(.enabled) } }
            if !app.path.isEmpty {
                Button(tr("Reveal in Finder"), systemImage: "magnifyingglass.circle", action: reveal)
                    .buttonStyle(.borderless)
            }
        }
    }

    private func reveal() {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: app.path)])
    }
}

struct NewRuleAndRelated: View {
    var newRule: (() -> Void)?
    let showRelated: () -> Void

    var body: some View {
        SecondaryActions {
            if let newRule { Button(tr("New Rule…"), systemImage: "plus", action: newRule) }
            Button(tr("Show Related"), systemImage: "magnifyingglass", action: showRelated)
        }
    }
}

struct AllowDenyAll: View {
    let app: AppIdentity
    let decide: (RuleAction) -> Void

    var body: some View {
        ViewThatFits(in: .horizontal) {
            ControlGroup { buttons }
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) { buttons }
        }
        .help(tr("Allow or deny every connection of \(app.name) with one rule"))
    }

    @ViewBuilder private var buttons: some View {
        Button(tr("Allow All…")) { decide(.allow) }
        Button(tr("Deny All…")) { decide(.deny) }
    }
}
