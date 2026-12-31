import ENGFCore
import SwiftUI

enum FlowDiagramMiddle: String, CaseIterable, Identifiable {
    case country = "Country", owner = "Network Owner", category = "Kind of Traffic"
    var id: String { rawValue }
    var title: String {
        switch self { case .country: tr("Country"); case .owner: tr("Network"); case .category: tr("Kind of Traffic") }
    }
}

struct FlowDiagram: Equatable {
    struct Entry: Equatable {
        enum Icon: Equatable { case app(AppIdentity), flag(String), symbol(String, Color) }
        var title: String
        var icon: Icon?
        var search: String?
    }

    static let height: CGFloat = 360, gap: CGFloat = 12, least: CGFloat = 5
    private static let limits = (7, 7, 9)
    private static let middleColor = Color.indigo

    private(set) var layout = SankeyLayout([], limits: (0, 0, 0), height: 0, gap: 0, least: 0)
    private var entries: [[Entry]] = [[], [], []]
    private var counts = [0, 0, 0]
    private var colors: [Int: Color] = [:]

    var total: UInt64 { layout.nodes.reduce(0) { $1.column == 0 ? $0 &+ $1.bytes : $0 } }

    init(_ data: GraphData, middle: FlowDiagramMiddle, owner: (Set<String>) -> NetworkOwner?) {
        var numbers: [[String: Int]] = [[:], [:], [:]]
        var entries: [[Entry]] = [[], [], []]
        func number(_ column: Int, _ key: String, _ entry: () -> Entry) -> Int {
            if let known = numbers[column][key] { return known }
            let number = entries[column].count
            numbers[column][key] = number
            entries[column].append(entry())
            return number
        }
        var flows: [SankeyLayout.Flow] = []
        for host in data.hosts.values.sorted(by: { $0.id < $1.id }) where host.total.bytes > 0 {
            let via = Self.middle(host, middle, owner)
            let second = number(1, via.key) { via.entry }
            let site = host.label == host.id && host.isAddress || host.isLAN ? host.label : DomainName.baseDomain(of: host.label)
            let third = number(2, site) { Entry(title: site, icon: nil, search: site) }
            for (id, share) in host.apps.sorted(by: { $0.key < $1.key }) where share.bytes > 0 {
                let app = data.apps[id]
                let first = number(0, id) { Entry(title: app?.name ?? id, icon: app.map { .app($0) }, search: app?.name ?? id) }
                flows.append(.init(bytes: share.bytes, first: first, second: second, third: third))
            }
        }
        layout = SankeyLayout(flows, limits: Self.limits, height: Self.height, gap: Self.gap, least: Self.least)
        self.entries = entries
        counts = entries.map(\.count)
        let shown = layout.nodes.filter { $0.column == 0 }.compactMap(\.key)
        colors = Dictionary(uniqueKeysWithValues: zip(shown, Theme.chartSlots))
    }

    private static func middle(_ host: GraphData.Host, _ middle: FlowDiagramMiddle, _ owner: (Set<String>) -> NetworkOwner?) -> (key: String, entry: Entry) {
        if host.isLAN { return ("lan", Entry(title: tr("Local Network"), icon: .symbol("house.fill", .teal), search: "lan")) }
        switch middle {
        case .country:
            guard let code = host.countryCode else { return ("??", Entry(title: tr("Unknown Country"), icon: .symbol("questionmark", .gray), search: nil)) }
            return (code, Entry(title: host.country ?? code, icon: .flag(code), search: host.country ?? code))
        case .owner:
            guard let owner = owner(host.ips) else { return ("", Entry(title: tr("Unknown Network"), icon: .symbol("questionmark", .gray), search: nil)) }
            return (String(owner.number), Entry(title: owner.organization, icon: .symbol("building.2.fill", .gray), search: nil))
        case .category:
            let category = host.category
            return (category.rawValue, Entry(title: category.title, icon: .symbol(category.symbol, category.color), search: nil))
        }
    }

    func entry(_ node: SankeyLayout.Node) -> Entry {
        if let key = node.key { return entries[node.column][key] }
        let shown = layout.nodes.count { $0.column == node.column && $0.key != nil }
        return Entry(title: tr("\(counts[node.column] - shown) more"), icon: nil, search: nil)
    }

    func color(_ node: SankeyLayout.Node) -> Color {
        switch node.column {
        case 0: node.key.flatMap { colors[$0] } ?? .gray
        case 1: if case .symbol(_, let color) = entry(node).icon { color } else { Self.middleColor }
        default: .secondary
        }
    }

    func color(_ link: SankeyLayout.Link) -> Color { color(layout.nodes[link.from]) }
}

struct FlowDiagramCard: View {
    @Environment(AppModel.self) private var model
    let data: GraphData
    let onOpen: (String) -> Void
    @AppStorage("engf.traffic.flowMiddle") private var chosen = FlowDiagramMiddle.country
    @State private var remembered = Remembered<Key, FlowDiagram>()

    private struct Key: Equatable {
        var version: Int
        var middle: FlowDiagramMiddle
    }

    private var choices: [FlowDiagramMiddle] {
        FlowDiagramMiddle.allCases.filter {
            switch $0 { case .country: model.settings.showLocations; case .owner: model.ownerDatabaseLoaded; case .category: true }
        }
    }

    var body: some View {
        let middle = choices.contains(chosen) ? chosen : .category
        let diagram = remembered.value(for: Key(version: data.version, middle: middle)) {
            FlowDiagram(data, middle: middle) { ips in ips.sorted().lazy.compactMap { model.ownerDatabase.owner(ip: $0) }.first }
        }
        SectionCard(tr("Traffic Flow"), symbol: "arrow.triangle.branch") {
            Picker(tr("Grouped by"), selection: Binding(get: { middle }, set: { chosen = $0 })) {
                ForEach(choices) { Text($0.title).tag($0) }
            }
            .labelsHidden()
            .fixedSize()
        } content: {
            if diagram.layout.nodes.isEmpty {
                PanelEmpty(tr("No traffic in this range"))
            } else {
                FlowDiagramView(diagram: diagram, onOpen: onOpen).frame(height: FlowDiagram.height)
            }
        }
    }
}

private struct FlowDiagramView: View {
    let diagram: FlowDiagram
    let onOpen: (String) -> Void
    @State private var hovered: Hover?
    @State private var tooltip: CGSize = .zero

    private enum Hover: Equatable { case node(Int), link(Int, CGPoint) }

    private static let bar: CGFloat = 8

    private struct Columns {
        let width: CGFloat
        var label: CGFloat { min(190, max(96, width * 0.2)) }
        func x(_ column: Int) -> CGFloat {
            switch column { case 0: label; case 1: (width - FlowDiagramView.bar) / 2; default: width - label - FlowDiagramView.bar }
        }
    }

    var body: some View {
        GeometryReader { geometry in
            let columns = Columns(width: geometry.size.width)
            ZStack(alignment: .topLeading) {
                ribbons(columns)
                    .onContinuousHover { phase in
                        let next: Hover? = if case .active(let point) = phase { link(at: point, columns).map { .link($0, point) } } else { nil }
                        if next != hovered { hovered = next }
                    }
                ForEach(Array(diagram.layout.nodes.enumerated()), id: \.element.id) { index, node in
                    nodeView(index, node, columns)
                }
                if let hovered { tip(hovered, columns, geometry.size) }
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(tr("Traffic flow from applications to sites"))
    }


    private func path(_ link: SankeyLayout.Link, _ columns: Columns) -> Path {
        let from = diagram.layout.nodes[link.from].column
        let a = columns.x(from) + Self.bar, b = columns.x(from + 1), middle = (a + b) / 2
        return Path { path in
            path.move(to: CGPoint(x: a, y: link.start.lowerBound))
            path.addCurve(to: CGPoint(x: b, y: link.end.lowerBound), control1: CGPoint(x: middle, y: link.start.lowerBound), control2: CGPoint(x: middle, y: link.end.lowerBound))
            path.addLine(to: CGPoint(x: b, y: link.end.upperBound))
            path.addCurve(to: CGPoint(x: a, y: link.start.upperBound), control1: CGPoint(x: middle, y: link.end.upperBound), control2: CGPoint(x: middle, y: link.start.upperBound))
            path.closeSubpath()
        }
    }

    private func isLit(_ index: Int, _ link: SankeyLayout.Link) -> Bool {
        switch hovered {
        case .node(let node): link.from == node || link.to == node
        case .link(let hovered, _): hovered == index
        case nil: false
        }
    }

    private func ribbons(_ columns: Columns) -> some View {
        ZStack {
            ForEach(Array(diagram.layout.links.enumerated()), id: \.offset) { index, link in
                let opacity = isLit(index, link) ? 0.6 : hovered == nil ? 0.28 : 0.1
                let start = diagram.color(link), end = diagram.layout.nodes[link.from].column == 0 ? diagram.color(diagram.layout.nodes[link.to]) : start
                let from = columns.x(diagram.layout.nodes[link.from].column) + Self.bar, to = columns.x(diagram.layout.nodes[link.to].column)
                path(link, columns).fill(LinearGradient(colors: [start.opacity(opacity), end.opacity(opacity * 0.8)],
                                                        startPoint: UnitPoint(x: from / columns.width, y: 0), endPoint: UnitPoint(x: to / columns.width, y: 0)))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .contentShape(Rectangle())
        .accessibilityHidden(true)
    }

    private func link(at point: CGPoint, _ columns: Columns) -> Int? {
        diagram.layout.links.enumerated().filter { path($0.element, columns).contains(point) }.min { $0.element.bytes < $1.element.bytes }?.offset
    }


    private func nodeView(_ index: Int, _ node: SankeyLayout.Node, _ columns: Columns) -> some View {
        let entry = diagram.entry(node), color = diagram.color(node), x = columns.x(node.column)
        let room = node.column == 1 ? min(columns.label, columns.x(2) - x - 2 * Self.bar) : columns.label
        let text = HStack(spacing: Theme.Spacing.mark) {
            if node.column != 0 { icon(entry) }
            Text(entry.title).lineLimit(1).truncationMode(.middle).layoutPriority(-1)
            if columns.label >= 130 { Text(Formatting.bytes(node.bytes)).foregroundStyle(.secondary).lineLimit(1).fixedSize() }
            if node.column == 0 { icon(entry) }
        }
        .font(.caption).tabularNumbers()
        .padding(.horizontal, Theme.Spacing.row)
        .frame(width: room, alignment: node.column == 0 ? .trailing : .leading)
        return ZStack(alignment: .topLeading) {
            RoundedRectangle(cornerRadius: 3, style: .continuous).fill(color.gradient)
                .frame(width: Self.bar, height: node.height)
                .offset(x: x, y: node.top)
            Button { if let search = entry.search { onOpen(search) } } label: {
                text.frame(height: max(node.height, FlowDiagram.least + FlowDiagram.gap - 1)).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .onHover { inside in
                if inside { hovered = .node(index) } else if hovered == .node(index) { hovered = nil }
            }
            .offset(x: node.column == 0 ? 0 : x + Self.bar, y: node.top + min(0, (node.height - FlowDiagram.least - FlowDiagram.gap + 1) / 2))
            .accessibilityLabel("\(entry.title), \(Formatting.bytes(node.bytes)), \(share(node.bytes))")
            .accessibilityHint(entry.search == nil ? "" : tr("Shows it in the Network Monitor"))
        }
    }

    @ViewBuilder private func icon(_ entry: FlowDiagram.Entry) -> some View {
        switch entry.icon {
        case .app(let app): AppIconTile(app: app, size: 14)
        case .flag(let code): CountryTag(code)
        case .symbol(let name, let color): Image(systemName: name).font(.caption2).foregroundStyle(color).accessibilityHidden(true)
        case nil: EmptyView()
        }
    }


    private func share(_ bytes: UInt64) -> String {
        let share = diagram.total > 0 ? Double(bytes) / Double(diagram.total) : 0
        return share < 0.01 ? tr("under 1%") : share.formatted(.percent.precision(.fractionLength(0)))
    }

    @ViewBuilder private func tip(_ hover: Hover, _ columns: Columns, _ size: CGSize) -> some View {
        switch hover {
        case .node(let index):
            let node = diagram.layout.nodes[index]
            let x = node.column == 2 ? columns.x(2) - tooltip.width - 8 : columns.x(node.column) + Self.bar + (node.column == 1 ? columns.label : 8)
            tip(diagram.entry(node).title, nil, node.bytes).offset(x: min(x, size.width - tooltip.width), y: min(node.top, size.height - tooltip.height))
        case .link(let index, let point):
            let link = diagram.layout.links[index]
            tip(diagram.entry(diagram.layout.nodes[link.from]).title, diagram.entry(diagram.layout.nodes[link.to]).title, link.bytes)
                .offset(x: min(point.x + 14, size.width - tooltip.width), y: min(max(0, point.y - 20), size.height - tooltip.height))
        }
    }

    private func tip(_ from: String, _ to: String?, _ bytes: UInt64) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
            HStack(spacing: Theme.Spacing.mark) {
                Text(from).fontWeight(.semibold)
                if let to { Image(systemName: "arrow.right").font(.caption2).foregroundStyle(.secondary); Text(to).fontWeight(.semibold) }
            }
            Text(tr("\(Formatting.bytes(bytes)), \(share(bytes)) of the traffic")).foregroundStyle(.secondary).tabularNumbers()
        }
        .font(.caption)
        .fixedSize()
        .chartTooltip()
        .onGeometryChange(for: CGSize.self) { $0.size } action: { tooltip = $0 }
    }
}
