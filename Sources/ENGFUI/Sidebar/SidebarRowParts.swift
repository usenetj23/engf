import SwiftUI
import ENGFCore

struct SidebarCount: View {
    let value: Int

    init(_ value: Int) { self.value = value }

    var body: some View {
        Text(Formatting.count(value)).font(.caption).foregroundStyle(.secondary).tabularNumbers()
    }
}

struct SidebarRouteRow: View {
    let route: Route
    var badge = 0

    var body: some View {
        Label(route.title, systemImage: route.symbolName)
            .badge(badge)
            .tag(SidebarSelection.route(route))
    }
}

extension View {
    func sidebarDropHighlight(_ id: UUID, target: Binding<UUID?>) -> some View {
        listRowBackground(target.wrappedValue == id ? Theme.accent.opacity(0.25) : Color.clear)
    }

    func sidebarDrop(_ id: UUID, target: Binding<UUID?>, accept: @escaping ([String]) -> Bool) -> some View {
        sidebarDropHighlight(id, target: target)
            .dropDestination(for: String.self) { payloads, _ in accept(payloads) } isTargeted: { hovering in
                SidebarDrop.track(hovering: hovering, row: id, target: target)
            }
    }
}

enum SidebarDrop {
    static func track(hovering: Bool, row: UUID, target: Binding<UUID?>) {
        if hovering {
            target.wrappedValue = row
        } else if target.wrappedValue == row {
            target.wrappedValue = nil
        }
    }
}

enum RuleGroupOrder {
    static func sorted(_ groups: [RuleGroup]) -> [RuleGroup] {
        groups.sorted { lhs, rhs in
            if lhs.sortOrder == rhs.sortOrder { return lhs.name < rhs.name }
            return lhs.sortOrder < rhs.sortOrder
        }
    }
}

struct SidebarDisclosure {
    let isCurrent: Bool, isExpanded: Bool

    var isOpen: Bool { isCurrent && isExpanded }
    var expandedAfterPress: Bool { !isOpen }
}
