import ENGFCore
import SwiftUI

struct AlertFacts: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    let parent: AppIdentity?
    @State private var isExpanded = false
    @State private var usage: [Double] = []
    @State private var origin: ProgramOrigin?

    var body: some View {
        let insight = model.alertInsight(for: alert)
        let isTracker = insight.tracker?.isListed == true
        VStack(alignment: .leading, spacing: Theme.Spacing.panel) {
            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: Theme.Spacing.panel) {
                GridRow {
                    Fact("number", tr("Address")) { plain(alert.endpoint.isAddressUnknown ? nil : alert.endpoint.ip) }
                    Fact("point.3.connected.trianglepath.dotted", tr("Network")) { plain(insight.owner.map { "\($0.organization) (AS\(String($0.number)))" }) }
                }
                GridRow {
                    Fact("character.cursor.ibeam", tr("Name")) { name(insight.reverseName) }
                    Fact(isTracker ? "eye.fill" : "server.rack", tr("Service"), color: isTracker ? Theme.attention : Theme.accent) { plain(service(insight)) }
                }
                GridRow {
                    if model.settings.showLocations {
                        Fact("mappin.and.ellipse", tr("Location (approx.)")) { plain(alert.endpoint.geo?.longName) }
                    }
                    Fact("wifi", tr("Interface")) { plain(alert.interface.displayName) }
                }
            }
            recent
            if isExpanded { details }
            Button {
                withAnimation(.snappy(duration: 0.2)) { isExpanded.toggle() }
            } label: {
                HStack(spacing: Theme.Spacing.xs) {
                    Image(systemName: "chevron.right").font(.system(size: 9, weight: .bold)).rotationEffect(.degrees(isExpanded ? 90 : 0))
                    Text(isExpanded ? tr("Hide details") : tr("Show details"))
                }
                .font(.callout.weight(.medium)).foregroundStyle(Theme.accent)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityValue(isExpanded ? tr("Expanded") : tr("Collapsed"))
        }
        .alertCard()
        .task(id: alert.app.path + (alert.app.signing.cdhash ?? "")) {
            origin = nil
            let found = await ProgramOrigin.cached(alert.app, isRunning: alert.pid != nil, forAlert: true)
            if !Task.isCancelled { origin = found }
        }
    }

    private func plain(_ text: String?) -> some View {
        Text(text ?? tr("Unknown")).foregroundStyle(text == nil ? .secondary : .primary)
            .lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(text ?? "")
    }

    private func service(_ insight: AlertInsight) -> String? {
        insight.tracker.map { $0.isListed ? "\($0.name), \($0.tracker.category.title)" : $0.name }
            ?? PortServices.name(for: alert.endpoint.servicePort(alert.direction))
    }

    @ViewBuilder private func name(_ reverse: String?) -> some View {
        if let host = alert.endpoint.host { plain(host) }
        else if let reverse { plain(tr("\(reverse) (reverse DNS)")) }
        else if model.canLookUpName(for: alert) {
            Button(tr("Look Up")) { Task { await model.lookUpName(for: alert) } }.buttonStyle(.link)
        } else { plain(nil) }
    }

    private var recent: some View {
        let total = usage.reduce(0, +)
        return HStack(spacing: Theme.Spacing.s) {
            SymbolTile(symbol: "chart.xyaxis.line", size: 22)
            VStack(alignment: .leading, spacing: 0) {
                Text(tr("This application, last 24 hours")).font(.caption2).foregroundStyle(.secondary)
                Text(total == 0 ? tr("No traffic") : Formatting.bytes(UInt64(total))).font(.callout).tabularNumbers()
            }
            .fixedSize()
            Spacer(minLength: Theme.Spacing.s)
            Sparkline(values: usage, color: Theme.accent).equatable()
                .frame(height: 24).opacity(total == 0 ? 0 : 1)
        }
        .accessibilityElement(children: .combine)
        .onAppear { usage = model.trafficSeries(for: .h24, appID: alert.app.id).map { Double($0.bytesIn) + Double($0.bytesOut) } }
    }

    @ViewBuilder private var details: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            Divider()
            if let pid = alert.pid, let command = ProcessChain.commandLine(pid: pid) { detail(tr("Command"), command, lines: 4) }
            if case let chain = alert.app.ancestors?.map(\.path) ?? alert.pid.map(ProcessChain.parents(of:)) ?? [], !chain.isEmpty {
                VStack(alignment: .leading, spacing: Theme.Spacing.line) {
                    Text(tr("Started from")).font(.caption2).foregroundStyle(.secondary)
                    ProcessChainText(paths: chain).font(.egMonoSmall).truncationMode(.middle).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityElement(children: .combine)
            }
            if let tool = model.hoodTool(for: alert) { detail(tr("Connection made for"), tool) }
            if let parent { detail(tr("Parent app"), parent.path) }
            detail(tr("Path"), alert.app.path)
            if let origin {
                detail(tr("Notarization"), shown(origin.notarization.title), help: shown(origin.notarization.reason))
                if let download = origin.download { detail(tr("Downloaded"), shown(download.text)) }
                if let package = origin.package {
                    detail(tr("Package"), [package.title, package.summary].compactMap { $0 }.joined(separator: ": "), lines: 3)
                    if let homepage = package.homepage { detail(tr("Home page"), homepage.absoluteString) }
                }
            }
            if let identifier = alert.app.helperBundleID ?? alert.app.bundleID { detail(tr("Identifier"), identifier) }
            if let pid = alert.pid { detail(tr("Process ID"), String(pid)) }
        }
    }

    private func detail(_ label: String, _ value: String, lines: Int? = nil, help: String = "") -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.line) {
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
