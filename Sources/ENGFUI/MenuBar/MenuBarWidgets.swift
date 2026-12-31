import SwiftUI
import ENGFCore

enum MenuBarWidgetData {
    static func topApps(_ traffic: [AppTraffic], rates: [String: Double], limit: Int) -> [(app: AppIdentity, rate: Double)] {
        var found: [(app: AppIdentity, rate: Double)] = []
        for item in traffic {
            if let rate = rates[item.app.id], rate > 0 { found.append((item.app, rate)) }
        }
        found.sort { $0.rate > $1.rate }
        return Array(found.prefix(limit))
    }

    static func blocked(since start: Date, in samples: [TrafficSample]) -> Int {
        samples.filter { $0.bucketStart >= start }.reduce(0) { $0 + $1.denied }
    }
}

private func header(_ title: String, _ symbol: String) -> some View {
    Label(title, systemImage: symbol).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
        .frame(height: 16, alignment: .leading)
}

private func emptyLine(_ text: String) -> some View {
    Text(text).font(.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
}

private extension View {
    func card(height: CGFloat) -> some View {
        padding(MenuBarMetrics.cardInset)
            .frame(maxWidth: .infinity, alignment: .topLeading)
            .frame(height: height, alignment: .top)
            .panelSurface()
    }
}

struct MenuBarTopApps: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let top = MenuBarWidgetData.topApps(model.allApplicationTraffic(range: .m5, appID: nil), rates: model.appRates,
                                            limit: MenuBarMetrics.topAppRows)
        VStack(alignment: .leading, spacing: 0) {
            header(tr("Top Apps Now"), MenuBarSection.topApps.symbolName)
            if top.isEmpty {
                emptyLine(tr("No traffic right now")).frame(maxHeight: .infinity)
            } else {
                ForEach(top, id: \.app.id) { item in
                    HStack(spacing: Theme.Spacing.panel) {
                        AppIconTile(app: item.app, size: 20)
                        Text(item.app.name).font(.callout).lineLimit(1)
                        Spacer(minLength: Theme.Spacing.row)
                        VStack(alignment: .trailing, spacing: Theme.Spacing.xxs) {
                            Text(Formatting.rate(item.rate)).font(.caption).tabularNumbers().lineLimit(1)
                            MeterBar(value: item.rate, total: top.first?.rate ?? 0, height: 5).frame(width: 76)
                        }
                    }
                    .frame(height: MenuBarMetrics.activeRow)
                    .contextMenu {
                        TemporaryAppAllowItem(model: model, app: item.app)
                        TemporaryAppDenyItems(model: model, app: item.app)
                    }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel(tr("\(item.app.name), \(Formatting.rate(item.rate))"))
                }
                Spacer(minLength: 0)
            }
        }
        .card(height: MenuBarMetrics.topApps)
    }
}

struct MenuBarFindings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let latest = Array(model.incidents.prefix(MenuBarMetrics.findingRows))
        Button { model.navigate(to: .incidents) } label: {
            VStack(alignment: .leading, spacing: 0) {
                header(tr("Latest Findings"), MenuBarSection.findings.symbolName)
                if latest.isEmpty {
                    emptyLine(tr("No findings")).frame(maxHeight: .infinity)
                } else {
                    ForEach(latest) { incident in
                        VStack(alignment: .leading, spacing: 0) {
                            Text(shown(incident.title)).font(.callout).lineLimit(1)
                            Text(tr("\(incident.subject.name), \(incident.last.formatted(.relative(presentation: .named)))"))
                                .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        }
                        .frame(height: MenuBarMetrics.findingRow, alignment: .leading)
                    }
                    Spacer(minLength: 0)
                }
            }
            .card(height: MenuBarMetrics.findings)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(tr("Show the incidents"))
    }
}

struct MenuBarLink: View {
    @Environment(AppModel.self) private var model

    private var summary: (value: String, color: Color) {
        guard model.settings.routingEnabled else { return (tr("Routing is off"), .secondary) }
        let routed = model.enforcedRules.filter { $0.isEnabled && $0.routeVia != nil }
        guard !routed.isEmpty else { return (tr("No app is routed"), .secondary) }
        let usingFallback = routed.contains { model.linkQuality.statuses[$0.id]?.state == .fallback }
        if case .failed = model.routingState { return (tr("Routing failed"), Theme.denied) }
        let state = [tr("\(routed.count) rules routed"), usingFallback ? tr("fallback in use") : nil,
                     model.routingState == .active ? nil : tr("not running")].compactMap(\.self)
        return (state.joined(separator: ", "),
                usingFallback || model.routingState != .active ? Theme.attention : Theme.allowed)
    }

    var body: some View {
        let shown = summary
        Button { model.navigate(to: .rules) } label: {
            HStack(spacing: Theme.Spacing.s) {
                SymbolTile(symbol: MenuBarSection.link.symbolName, color: shown.color, size: 28)
                VStack(alignment: .leading, spacing: 0) {
                    Text(tr("Link in Use")).font(.caption).foregroundStyle(.secondary)
                    Text(shown.value).font(.caption.weight(.semibold)).lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .panelBackground(height: MenuBarMetrics.tile)
        }
        .buttonStyle(.plain)
        .help(tr("Routing state and the links that rules use"))
    }
}

struct MenuBarBlockedToday: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let start = Calendar.current.startOfDay(for: model.clock())
        let count = MenuBarWidgetData.blocked(since: start, in: model.trafficSeries(for: .h24))
        Button { model.showDeniedInMonitor() } label: {
            HStack(spacing: Theme.Spacing.panel) {
                SymbolTile(symbol: "nosign", color: count == 0 ? .secondary : Theme.denied)
                Text(tr("Blocked Today")).font(.callout.weight(.semibold))
                Spacer(minLength: 0)
                Text(Formatting.count(count)).font(.callout.weight(.semibold)).tabularNumbers()
            }
            .panelBackground(height: MenuBarMetrics.denied)
        }
        .buttonStyle(.plain)
        .help(tr("Connections denied since midnight"))
        .accessibilityLabel(tr("Blocked today"))
        .accessibilityValue(tr("\(count)"))
    }
}
