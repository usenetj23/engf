import Foundation

public enum MenuBarFigure: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case denied, allowed, traffic, connections, rules, dnsEncryption
    case sent, received
    case rate
    case gauges

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .denied: tr("Denied, 24 h")
        case .allowed: tr("Allowed, 24 h")
        case .traffic: tr("Traffic, 24 h")
        case .connections: tr("Open connections")
        case .rules: tr("Rules")
        case .dnsEncryption: tr("DNS Encryption")
        case .sent: tr("Sent, 24 h")
        case .received: tr("Received, 24 h")
        case .rate: tr("Current speed")
        case .gauges: tr("Speed gauges")
        }
    }

    public var isResizable: Bool { self != .gauges }
}

public struct MenuBarWidget: Sendable, Codable, Hashable, Identifiable {
    public enum Size: String, Sendable, Codable { case small, large }

    public var figure: MenuBarFigure
    public var size: Size
    public var id: String { figure.rawValue }
    public var rows: Int { size == .large ? 2 : 1 }

    public init(_ figure: MenuBarFigure, _ size: Size = .small) {
        self.figure = figure
        self.size = figure.isResizable ? size : .large
    }
}

public struct MenuBarWidgetLayout: Sendable, Codable, Hashable {
    public private(set) var items: [MenuBarWidget]

    public static let standard = MenuBarWidgetLayout([MenuBarWidget(.denied, .large), MenuBarWidget(.traffic), MenuBarWidget(.dnsEncryption)])

    public init(_ items: [MenuBarWidget]) {
        var seen = Set<MenuBarFigure>()
        self.items = items.filter { seen.insert($0.figure).inserted }.map { MenuBarWidget($0.figure, $0.size) }
    }

    init(tiles: [MenuBarFigure]?) {
        guard let tiles, tiles.count == 3 else { self = .standard; return }
        self.init([MenuBarWidget(tiles[0], .large), MenuBarWidget(tiles[1]), MenuBarWidget(tiles[2])])
    }

    public var unused: [MenuBarFigure] { MenuBarFigure.allCases.filter { figure in !items.contains { $0.figure == figure } } }

    public var columns: [[MenuBarWidget]] {
        items.reduce(into: [[], []]) { columns, widget in
            let heights = columns.map { $0.reduce(0) { $0 + $1.rows } }
            columns[heights[1] < heights[0] ? 1 : 0].append(widget)
        }
    }

    public func removing(_ figure: MenuBarFigure) -> MenuBarWidgetLayout { MenuBarWidgetLayout(items.filter { $0.figure != figure }) }

    public func resizing(_ figure: MenuBarFigure) -> MenuBarWidgetLayout {
        MenuBarWidgetLayout(items.map { $0.figure == figure ? MenuBarWidget(figure, $0.size == .large ? .small : .large) : $0 })
    }

    public func placing(_ figure: MenuBarFigure, at target: MenuBarFigure? = nil) -> MenuBarWidgetLayout {
        guard figure != target else { return self }
        let widget = items.first { $0.figure == figure } ?? MenuBarWidget(figure)
        let place = items.firstIndex { $0.figure == target }
        var rest = items.filter { $0.figure != figure }
        rest.insert(widget, at: min(place ?? rest.count, rest.count))
        return MenuBarWidgetLayout(rest)
    }

    private enum CodingKeys: String, CodingKey { case items }

    public init(from decoder: Decoder) throws {
        var list = try decoder.container(keyedBy: CodingKeys.self).nestedUnkeyedContainer(forKey: .items)
        var found: [MenuBarWidget] = []
        while !list.isAtEnd {
            if let item = try? list.decode(MenuBarWidget.self) { found.append(item) } else { _ = try? list.decode(Skipped.self) }
        }
        self.init(found)
    }

    private struct Skipped: Decodable {}
}
