import ENGFCore
import SwiftUI

struct AlertFacts: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    let parent: AppIdentity?
    @State private var isExpanded = false
    @State private var usage: [Double] = []

    var body: some View {
        let insight = model.alertInsight(for: alert)
        VStack(alignment: .leading, spacing: 10) {
            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 10) {
                GridRow {
                    Fact("number", "Address") { plain(alert.endpoint.isAddressUnknown ? nil : alert.endpoint.ip) }
                    Fact("building.2.fill", "Owner") { plain(insight.owner.map { "\($0.organization) (AS\(String($0.number)))" }) }
                }
                GridRow {
                    Fact("character.cursor.ibeam", "Name") { name(insight.reverseName) }
                    Fact(insight.tracker == nil ? "server.rack" : "eye.fill", "Service", color: insight.tracker == nil ? Theme.accent : Theme.attention) { plain(service(insight)) }
                }
                GridRow {
                    if model.settings.showLocations {
                        Fact("mappin.and.ellipse", "Location (approx.)") { plain(alert.endpoint.geo?.longName) }
                    }
                    Fact("wifi", "Interface") { plain(alert.interface.displayName) }
                }
            }
            recent
            if isExpanded { details }
            Button {
                withAnimation(.snappy(duration: 0.2)) { isExpanded.toggle() }
            } label: {
                HStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: "chevron.right").font(.system(size: 9, weight: .bold)).rotationEffect(.degrees(isExpanded ? 90 : 0))
                    Text(isExpanded ? "Hide details" : "Show details")
                }
                .font(.callout.weight(.medium)).foregroundStyle(Theme.accent)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityValue(isExpanded ? "Expanded" : "Collapsed")
        }
        .alertCard()
    }

    private func plain(_ text: String?) -> some View {
        Text(text ?? "Unknown").foregroundStyle(text == nil ? .secondary : .primary)
            .lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(text ?? "")
    }

    private func service(_ insight: AlertInsight) -> String? {
        insight.tracker.map { "\($0.tracker.name) by \($0.tracker.company), \($0.tracker.category.title)" }
            ?? PortServices.name(for: alert.endpoint.servicePort(alert.direction))
    }

    @ViewBuilder private func name(_ reverse: String?) -> some View {
        if let host = alert.endpoint.host { plain(host) }
        else if let reverse { plain("\(reverse) (reverse DNS)") }
        else if model.canLookUpName(for: alert) {
            Button("Look Up") { Task { await model.lookUpName(for: alert) } }.buttonStyle(.link)
        } else { plain(nil) }
    }

    private var recent: some View {
        let total = usage.reduce(0, +)
        return HStack(spacing: Theme.Spacing.s) {
            SymbolTile(symbol: "chart.xyaxis.line", size: 22)
            VStack(alignment: .leading, spacing: 0) {
                Text("This application, last 24 hours").font(.caption2).foregroundStyle(.secondary)
                Text(total == 0 ? "No traffic" : Formatting.bytes(UInt64(total))).font(.callout).tabularNumbers()
            }
            .fixedSize()
            Spacer(minLength: 8)
            Sparkline(values: usage, color: Theme.accent).equatable()
                .frame(height: 24).opacity(total == 0 ? 0 : 1)
        }
        .accessibilityElement(children: .combine)
        .onAppear { usage = model.trafficSeries(for: .h24, appID: alert.app.id).map { Double($0.bytesIn) + Double($0.bytesOut) } }
    }

    @ViewBuilder private var details: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            Divider()
            if let pid = alert.pid, let command = ProcessChain.commandLine(pid: pid) { detail("Command", command, lines: 4) }
            if let pid = alert.pid, case let chain = ProcessChain.parents(of: pid), !chain.isEmpty {
                detail("Started from", chain.map { ($0 as NSString).lastPathComponent }.joined(separator: " ← "), help: chain.joined(separator: "\n"))
            }
            if let parent { detail("Parent app", parent.path) }
            detail("Path", alert.app.path)
            if let identifier = alert.app.helperBundleID ?? alert.app.bundleID { detail("Identifier", identifier) }
            if let pid = alert.pid { detail("Process ID", String(pid)) }
        }
    }

    private func detail(_ label: String, _ value: String, lines: Int? = nil, help: String = "") -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(label).font(.caption2).foregroundStyle(.secondary)
            Text(value).font(.egMonoSmall).lineLimit(lines).truncationMode(.middle).textSelection(.enabled).help(help)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

private struct Fact<Value: View>: View {
    let symbol: String, label: String, color: Color
    let value: Value

    init(_ symbol: String, _ label: String, color: Color = Theme.accent, @ViewBuilder value: () -> Value) {
        self.symbol = symbol; self.label = label; self.color = color; self.value = value()
    }

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            SymbolTile(symbol: symbol, color: color, size: 22)
            VStack(alignment: .leading, spacing: 0) {
                Text(label).font(.caption2).foregroundStyle(.secondary)
                value.font(.callout).tabularNumbers()
            }
        }
        .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}
