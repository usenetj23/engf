import Foundation

public enum MenuBarSection: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case activity
    case recentDenials
    case figures
    case profile
    case topApps
    case findings
    case link
    case blockedToday

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .activity: tr("Traffic and Apps")
        case .recentDenials: tr("Recently Denied")
        case .figures: tr("Widgets")
        case .profile: tr("Profile and Hosts File")
        case .topApps: tr("Top Apps Now")
        case .findings: tr("Latest Findings")
        case .link: tr("Link in Use")
        case .blockedToday: tr("Blocked Today")
        }
    }

    public var symbolName: String {
        switch self {
        case .activity: "chart.bar.fill"
        case .recentDenials: "nosign"
        case .figures: "square.grid.2x2"
        case .profile: "person.crop.circle"
        case .topApps: "speedometer"
        case .findings: "scope"
        case .link: "arrow.triangle.branch"
        case .blockedToday: "hand.raised"
        }
    }
}

public struct MenuBarSectionLayout: Sendable, Codable, Hashable {
    public struct Item: Sendable, Codable, Hashable, Identifiable {
        public var section: MenuBarSection
        public var isEnabled: Bool
        public var id: String { section.rawValue }
        public init(_ section: MenuBarSection, isEnabled: Bool) { self.section = section; self.isEnabled = isEnabled }
    }

    public private(set) var items: [Item]

    public static let standard = MenuBarSectionLayout(items: standardItems)

    private static let standardItems: [Item] = [
        Item(.activity, isEnabled: true), Item(.recentDenials, isEnabled: true), Item(.figures, isEnabled: true),
        Item(.profile, isEnabled: true), Item(.topApps, isEnabled: false), Item(.findings, isEnabled: false),
        Item(.link, isEnabled: false), Item(.blockedToday, isEnabled: false)]

    public init(items: [Item]) { self.items = Self.sanitized(items) }

    public var enabled: [MenuBarSection] { items.filter(\.isEnabled).map(\.section) }

    public func isEnabled(_ section: MenuBarSection) -> Bool { items.first { $0.section == section }?.isEnabled ?? false }

    public mutating func setEnabled(_ section: MenuBarSection, _ on: Bool) {
        guard let index = items.firstIndex(where: { $0.section == section }) else { return }
        items[index].isEnabled = on
    }

    public mutating func move(from source: IndexSet, to destination: Int) {
        let moved = source.sorted().map { items[$0] }
        let before = source.filter { $0 < destination }.count
        for index in source.sorted(by: >) { items.remove(at: index) }
        items.insert(contentsOf: moved, at: min(items.count, max(0, destination - before)))
    }

    static func sanitized(_ items: [Item]) -> [Item] {
        var seen = Set<MenuBarSection>()
        var result = items.filter { seen.insert($0.section).inserted }
        for item in standardItems where !seen.contains(item.section) { result.append(item) }
        return result
    }

    private enum CodingKeys: String, CodingKey { case items }

    public init(from decoder: Decoder) throws {
        guard let c = try? decoder.container(keyedBy: CodingKeys.self), var list = try? c.nestedUnkeyedContainer(forKey: .items) else {
            self = .standard
            return
        }
        var found: [Item] = []
        while !list.isAtEnd {
            if let item = try? list.decode(Item.self) { found.append(item) } else { _ = try? list.decode(Discard.self) }
        }
        self = found.isEmpty ? .standard : MenuBarSectionLayout(items: found)
    }

    private struct Discard: Decodable {}
}
