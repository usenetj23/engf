import SwiftUI
import ENGFCore

struct ThisMacSection: View {
    @Environment(AppModel.self) private var model
    @State private var showsInOrder = false

    private struct Row: Identifiable {
        let id: String
        let title: String
        let detail: String
        let help: String
        let tag: (text: String, tone: TagLabel.Tone)?
        let pane: MacSettingsPane?
        let isInOrder: Bool
        let rank: Int
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            header
            if let check = model.macCheck {
                rows(check)
            } else {
                Text(model.macCheckRunning ? "Reading the settings of this Mac" : "Not checked yet")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .task { model.checkThisMac() }
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
            Text("This Mac").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            if let check = model.macCheck {
                Text(Self.countText(check.attentionCount)).font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: Theme.Spacing.s)
            if model.macCheckRunning { ProgressView().controlSize(.small) }
            Button("Mac Benchmark") { model.benchmarkRequested = true }
                .controlSize(.small)
                .help("Show every recommendation of the CIS benchmark for this macOS and how this Mac meets it")
            Button("Check Again") { model.checkThisMac() }
                .controlSize(.small)
                .disabled(model.macCheckRunning)
                .help("Read the sharing, remote access and firewall settings of this Mac again. Nothing is changed.")
        }
    }

    static func countText(_ count: Int) -> String {
        switch count {
        case 0: "nothing needs attention"
        case 1: "1 setting needs attention"
        default: "\(count) settings need attention"
        }
    }

    @ViewBuilder private func rows(_ check: MacCheck) -> some View {
        let all = Self.rows(check)
        let attention = all.filter { !$0.isInOrder }.sorted { ($0.tag != nil ? 1 : 0, $0.rank) > ($1.tag != nil ? 1 : 0, $1.rank) }
        let unknown = check.exposure.filter { $0.state == .unknown }.map(\.title)
            + check.system.filter { $0.status == .skipped }.map(\.title)
        let inOrder = all.filter(\.isInOrder)
        ForEach(attention) { row in rowView(row) }
        if !unknown.isEmpty {
            Text("Status unknown: \(unknown.joined(separator: ", "))")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                .help("These settings could not be read on this macOS version. They count neither as in order nor as a problem.")
        }
        if !inOrder.isEmpty {
            DisclosureGroup(isExpanded: $showsInOrder) {
                ForEach(inOrder) { row in rowView(row) }
            } label: {
                Text(inOrder.count == 1 ? "1 setting in order" : "\(inOrder.count) settings in order").font(.callout)
            }
        }
    }

    private func rowView(_ row: Row) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
            Text(row.title).font(.callout)
            Text(row.detail).font(.callout).foregroundStyle(.secondary).lineLimit(2)
            Spacer(minLength: Theme.Spacing.s)
            if let tag = row.tag { TagLabel(tag.text, tone: tag.tone) }
            if let pane = row.pane {
                Button("Open Settings") { model.openSystemSettings(SystemSettingsPane(pane)) }
                    .controlSize(.small)
                    .help("Open this setting in System Settings")
            }
        }
        .help(row.help)
    }

    private static func rows(_ check: MacCheck) -> [Row] {
        let exposure = check.exposure.filter { $0.state != .unknown }.map { item in
            Row(id: item.id, title: item.title, detail: item.detail, help: item.help,
                tag: item.needsAttention ? tag(item.weight) : nil, pane: item.pane, isInOrder: item.state == .inOrder,
                rank: item.weight.rawValue)
        }
        let system = check.system.filter { $0.status != .skipped }.map { item in
            Row(id: "system-" + item.id, title: item.title, detail: item.detail, help: item.fix ?? item.detail,
                tag: MacCheck.needsAttention(item) ? tag(item.severity) : nil, pane: nil, isInOrder: !MacCheck.needsAttention(item),
                rank: rank(item.severity))
        }
        return exposure + system
    }

    private static func tag(_ weight: MacExposureWeight) -> (text: String, tone: TagLabel.Tone) {
        switch weight {
        case .high: ("HIGH", .danger)
        case .medium: ("MEDIUM", .warning)
        case .low, .info: ("LOW", .info)
        }
    }

    private static func rank(_ severity: Severity) -> Int {
        switch severity {
        case .critical, .high: MacExposureWeight.high.rawValue
        case .medium: MacExposureWeight.medium.rawValue
        case .low: MacExposureWeight.low.rawValue
        case .info: MacExposureWeight.info.rawValue
        }
    }

    private static func tag(_ severity: Severity) -> (text: String, tone: TagLabel.Tone) {
        switch severity {
        case .critical, .high: ("HIGH", .danger)
        case .medium: ("MEDIUM", .warning)
        case .low, .info: ("LOW", .info)
        }
    }
}
