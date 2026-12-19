import Foundation
import ENGFCore

extension AppGroup {
    func including(_ app: AppIdentity, _ isMember: Bool) -> AppGroup {
        var next = self
        if isMember {
            if !contains(app) { next.members.append(app.ref()) }
        } else {
            next.members.removeAll { $0.matches(app) }
        }
        return next
    }

    static func typedTags(_ text: String) -> [String] {
        text.split { $0 == "," || $0 == ";" || $0.isNewline }.map(String.init)
    }
}

enum AppGroupSheetLogic {
    static let baseName = "New Group"

    static func freshName(among groups: [AppGroup]) -> String {
        let taken = Set(groups.map(\.name))
        guard taken.contains(baseName) else { return baseName }
        let number = (2...).first { !taken.contains("\(baseName) \($0)") } ?? 2
        return "\(baseName) \(number)"
    }

    static func candidates(_ apps: [AppIdentity], outside group: AppGroup) -> [AppIdentity] {
        apps.filter { !group.contains($0) }.sorted { lhs, rhs in
            switch lhs.name.localizedStandardCompare(rhs.name) {
            case .orderedAscending: true
            case .orderedDescending: false
            case .orderedSame: lhs.path < rhs.path
            }
        }
    }

    static func menuTitles(_ candidates: [AppIdentity]) -> [String] {
        let counts = Dictionary(candidates.map { ($0.name, 1) }, uniquingKeysWith: +)
        return candidates.map { app in
            (counts[app.name] ?? 0) > 1 ? "\(app.name) (\((app.path as NSString).deletingLastPathComponent))" : app.name
        }
    }

    static func deleteButton(rules: Int) -> String {
        rules == 0 ? "Delete Group" : "Delete Group and \(rules) \(rules == 1 ? "Rule" : "Rules")"
    }

    static func deleteMessage(rules: Int) -> String {
        guard rules > 0 else { return "The applications in it are not affected." }
        let one = rules == 1
        return "\(rules) \(one ? "rule targets" : "rules target") this group and can’t match anything without it, so "
            + "\(one ? "it is" : "they are") deleted with the group. The applications themselves are not affected."
    }

    static func selectionAfterDeleting(at index: Int?, remaining: [AppGroup]) -> UUID? {
        let place = index ?? 0
        return remaining.indices.contains(place) ? remaining[place].id : remaining.last?.id
    }
}
