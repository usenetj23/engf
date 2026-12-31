import ENGFCore
import SwiftUI

struct TrafficGraphStage: View {
    let data: GraphData
    let isNarrowed: Bool
    @Binding var selection: GraphTarget?
    let score: PrivacyScore?
    let report: TrafficReport

    @Environment(AppModel.self) private var model
    @AppStorage("traffic.graph.panels") private var showPanels = true
    @AppStorage("traffic.graph.mode") private var mode = GraphMode.all
    @AppStorage("traffic.graph.grouping") private var grouping = GraphGrouping.app
    @State private var category: TrafficCategory?
    @State private var path: [GraphFocus] = []
    @State private var pointer = GraphPointer()
    @State private var showLegend = false

    private static let panelWidth: CGFloat = 300
    private static let barHeight: CGFloat = 60

    private var options: GraphScene.Options {
        .init(mode: mode, grouping: grouping == .owner && !model.ownerDatabaseLoaded ? .app : grouping, category: category, path: path)
    }

    private var scene: GraphScene {
        let gateways = model.lanDevices.filter { $0.sources.contains(.gateway) }
        let input = GraphScene.Input(
            data: data, devices: model.lanDeviceRows(), router: gateways.first { !$0.isIPv6 } ?? gateways.first,
            ownAddresses: Set(model.ownAddresses.map(\.description)), networks: model.lanNetworks().networks, isNarrowed: isNarrowed,
            isBad: { ips in ips.contains { model.threatVerdict(forIP: $0)?.isBad == true } },
            owner: { ips in ips.sorted().lazy.compactMap { model.ownerDatabase.owner(ip: $0) }.first })
        return GraphScene.make(input, options)
    }

    var body: some View {
        let scene = scene
        GraphCanvas(scene: scene, selection: $selection, pointer: pointer,
                    insets: EdgeInsets(top: Self.barHeight, leading: showPanels ? Self.panelWidth + Theme.Spacing.l : 0, bottom: Theme.Spacing.l, trailing: 0), open: open)
            .contextMenu { GraphMenu(scene: scene, pointer: pointer, open: open) }
            .overlay { GraphTooltip(scene: scene, pointer: pointer) }
            .overlay {
                if scene.groups.isEmpty { ContentUnavailableView(tr("Nothing Here"), systemImage: "point.3.connected.trianglepath.dotted") }
            }
            .overlay(alignment: .top) { controls.padding(Theme.Spacing.m) }
            .overlay(alignment: .topLeading) {
                if showPanels {
                    panels.frame(width: Self.panelWidth).padding(.leading, Theme.Spacing.m).padding(.top, Self.barHeight).padding(.bottom, Theme.Spacing.m)
                }
            }
            .overlay(alignment: .bottom) { if !path.isEmpty { steps.padding(Theme.Spacing.m) } }
            .onChange(of: mode) { path = []; selection = nil }
            .onChange(of: grouping) { path = [] }
            .onExitCommand { if path.isEmpty { selection = nil } else { path.removeLast() } }
    }


    private func open(_ target: GraphTarget) {
        switch target {
        case .internet: mode = .wan
        case .more(let focus): step(into: focus)
        case .group(let id):
            guard let group = scene.groups.first(where: { $0.id == id }) else { return }
            step(into: .group(id, title: group.title))
        case .host(let id):
            guard let host = data.hosts[id], !host.isLAN else { return }
            step(into: .host(id, title: host.label))
        case .mac, .router, .device: selection = target
        }
    }

    private func step(into focus: GraphFocus) {
        guard !path.contains(focus) else { return }
        path.append(focus)
        if case .host(let id, _) = focus { selection = .host(id) } else { selection = nil }
    }

    private var steps: some View {
        HStack(spacing: Theme.Spacing.xs) {
            Button(mode.title, systemImage: "chevron.backward") { path = []; selection = nil }
            ForEach(Array(path.enumerated()), id: \.offset) { index, focus in
                Image(systemName: "chevron.right").font(.caption2).foregroundStyle(.tertiary).accessibilityHidden(true)
                Button(focus.title) { path = Array(path.prefix(index + 1)); selection = nil }.disabled(index == path.count - 1)
            }
        }
        .buttonStyle(.borderless).lineLimit(1)
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
        .floatingGlass()
    }


    private var controls: some View {
        HStack(spacing: Theme.Spacing.m) {
            Toggle(isOn: $showPanels) { Image(systemName: "sidebar.leading") }
                .toggleStyle(.button)
                .help(showPanels ? tr("Hide Panels") : tr("Show Panels"))
                .accessibilityLabel(showPanels ? tr("Hide Panels") : tr("Show Panels"))
            PillSegmented(selection: $mode, options: GraphMode.allCases.map { ($0, $0.title) }, accessibilityLabel: tr("Networks"))
            if mode != .lan {
                Picker(tr("Group by"), selection: $grouping) {
                    ForEach(GraphGrouping.allCases.filter { $0 != .owner || model.ownerDatabaseLoaded }) { Text($0.title).tag($0) }
                }
                .fixedSize()
            }
            Picker(tr("Traffic"), selection: $category) {
                Text(tr("All Traffic")).tag(TrafficCategory?.none)
                Divider()
                ForEach(TrafficCategory.allCases, id: \.self) { Text($0.title).tag(Optional($0)) }
            }
            .labelsHidden().fixedSize()
            Button { showLegend.toggle() } label: { Image(systemName: "info.circle") }
                .buttonStyle(.borderless)
                .help(tr("Legend"))
                .accessibilityLabel(tr("Legend"))
                .popover(isPresented: $showLegend, arrowEdge: .bottom) { GraphLegend().padding(Theme.Spacing.m).frame(width: 300) }
        }
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
        .floatingGlass()
    }

    private var panels: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                GraphTotals(totals: report.totals)
                TopDestinationsCard(destinations: report.topDestinations, onOpen: { model.navigate(to: .networkMonitor, search: $0.host) })
                if let score { PrivacyScoreCard(score: score) }
            }
        }
        .scrollIndicators(.never)
    }
}

private struct GraphMenu: View {
    @Environment(AppModel.self) private var model
    let scene: GraphScene
    let pointer: GraphPointer
    let open: (GraphTarget) -> Void

    var body: some View {
        switch pointer.target {
        case .host(let id):
            Button(tr("Focus")) { open(.host(id)) }
            Button(tr("Show in Network Monitor")) { model.navigate(to: .networkMonitor, search: "host:\"\(id)\"") }
            Divider()
            Button(tr("Block")) { model.blockGraphHost(id, ips: ips(of: id)) }
        case .group(let id):
            if let group = scene.groups.first(where: { $0.id == id }) {
                Button(tr("Focus")) { open(.group(id)) }
                switch group.hub {
                case .app(let app):
                    Button(tr("Show in Network Monitor")) { model.navigate(to: .networkMonitor, search: "app:\"\(app.name)\"") }
                    Button(tr("Filter Everything by \(app.name)")) { model.filterEverything(byApp: app) }
                case .flag(let code):
                    Button(tr("Show in Network Monitor")) { model.navigate(to: .networkMonitor, search: "country:\"\(group.title)\"") }
                    Button(tr("Filter Everything by \(group.title)")) { model.filterEverything(byCountry: code, name: group.title) }
                default: EmptyView()
                }
            }
        case .device(let ip):
            Button(tr("Show in Network Monitor")) { model.navigate(to: .networkMonitor, search: "ip:\(ip)") }
            Button(tr("Open LAN Devices")) { model.openWindow(id: AppModel.lanDevicesWindowID) }
        case .more, .internet:
            if let target = pointer.target { Button(tr("Open")) { open(target) } }
        case .mac, .router, nil: EmptyView()
        }
    }

    private func ips(of host: String) -> [String] { Array(Set(model.connections.filter { $0.endpoint.displayHost == host }.map(\.endpoint.ip))) }
}

private struct GraphTooltip: View {
    let scene: GraphScene
    let pointer: GraphPointer

    private var content: MapTooltip.Content? {
        guard let target = pointer.target else { return nil }
        if case .group(let id) = target {
            guard let group = scene.groups.first(where: { $0.id == id }) else { return nil }
            let total = group.nodes.reduce(into: GraphData.Share()) { $0.add($1.share) }
            return .init(title: group.title, lines: [group.id.hasPrefix("device:") ? tr("\(group.count) devices") : tr("\(group.count) hosts")] + lines(total), hint: tr("Double-click to open"))
        }
        let nodes = scene.groups.flatMap(\.nodes).filter { $0.target == target }
        guard let node = nodes.first else { return nil }
        let total = nodes.reduce(into: GraphData.Share()) { $0.add($1.share) }
        let isFolded = if case .more = target { true } else { target == .internet }
        return .init(title: node.title, subtitle: node.subtitle.isEmpty ? nil : node.subtitle, lines: lines(total), hint: isFolded ? tr("Click to open") : nil)
    }

    private func lines(_ share: GraphData.Share) -> [String] {
        guard share != GraphData.Share() else { return [] }
        return [share.denied > 0 ? tr("\(share.allowed) allowed, \(share.denied) denied") : tr("\(share.allowed) allowed"),
                tr("\(Formatting.bytes(share.received)) received, \(Formatting.bytes(share.sent)) sent")]
    }

    var body: some View {
        GeometryReader { proxy in
            if let content { MapTooltip(content: content, pointer: pointer.place, size: proxy.size) }
        }
        .allowsHitTesting(false)
    }
}

private struct GraphLegend: View {
    var body: some View {
        Grid(alignment: .leading, horizontalSpacing: Theme.Spacing.m, verticalSpacing: Theme.Spacing.s) {
            ForEach(TrafficCategory.allCases, id: \.self) { category in row(category.title) { Circle().fill(category.color).frame(width: 11, height: 11) } }
            row(tr("Blocked")) { Circle().fill(Theme.denied).frame(width: 11, height: 11) }
            row(tr("Bad reputation")) { Circle().fill(Theme.attention).frame(width: 9, height: 9) }
            Divider()
            row(tr("More traffic, a bigger disc")) {
                HStack(spacing: 3) { Circle().frame(width: 5, height: 5); Circle().frame(width: 14, height: 14) }.foregroundStyle(.secondary)
            }
            row(tr("Sent now")) { Capsule().fill(Theme.outgoing).frame(width: 22, height: 4) }
            row(tr("Received now")) { Capsule().fill(Theme.incoming).frame(width: 22, height: 4) }
            row(tr("New device")) { Circle().fill(Theme.accent).frame(width: 9, height: 9) }
            row(tr("Not seen for 15 minutes")) { Line().stroke(.secondary, style: StrokeStyle(lineWidth: 1.5, dash: [4, 4])).frame(width: 28, height: 2) }
        }
        .font(.callout)
    }

    private nonisolated struct Line: Shape {
        func path(in rect: CGRect) -> Path { Path { $0.move(to: CGPoint(x: rect.minX, y: rect.midY)); $0.addLine(to: CGPoint(x: rect.maxX, y: rect.midY)) } }
    }

    private func row(_ name: String, @ViewBuilder _ sample: () -> some View) -> some View {
        GridRow { sample().frame(width: 32); Text(name) }
    }
}

private struct GraphTotals: View {
    let totals: TrafficTotals
    @Environment(AppModel.self) private var model

    var body: some View {
        Card(padding: Theme.Spacing.m) {
            Grid(alignment: .leading, horizontalSpacing: Theme.Spacing.l, verticalSpacing: Theme.Spacing.xs) {
                row("speedometer", tr("Download Rate"), Formatting.rate(model.liveInRate), Theme.incoming)
                row("speedometer", tr("Upload Rate"), Formatting.rate(model.liveOutRate), Theme.outgoing)
                row("arrow.down", tr("Downloaded##traffic"), Formatting.bytes(totals.bytesIn), Theme.incoming)
                row("arrow.up", tr("Uploaded"), Formatting.bytes(totals.bytesOut), Theme.outgoing)
                row("link", tr("Connections"), Formatting.count(totals.connections), Theme.accent)
                row("hand.raised.fill", tr("Denied"), Formatting.count(totals.denied), Theme.denied)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func row(_ symbol: String, _ label: String, _ value: String, _ color: Color) -> some View {
        GridRow {
            HStack(spacing: Theme.Spacing.row) {
                SymbolTile(symbol: symbol, color: color, size: 18)
                Text(label).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            }
            Text(value).font(.callout).tabularNumbers()
        }
    }
}
