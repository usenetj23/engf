import Foundation

public enum ReferenceTarget: Sendable, Hashable {
    case appGroup(UUID)
    case hostGroup(UUID)
    case portGroup(UUID)
    case ruleGroup(UUID)
    case profile(UUID)
    case blocklist(UUID)
    case schedule(UUID)
    case tag(String)
}

public struct Reference: Sendable, Hashable, Identifiable {
    public enum Holder: Sendable, Hashable {
        case rule(UUID)
        case profile(UUID)
        case appGroup(UUID)
        case blocklist(UUID)
        case setting(String)
    }

    public var holder: Holder
    public var holderName: String
    public var detail: String

    public var id: String { "\(holder)-\(detail)" }
    public var ruleID: UUID? { if case .rule(let id) = holder { id } else { nil } }

    public init(holder: Holder, holderName: String, detail: String) {
        self.holder = holder; self.holderName = holderName; self.detail = detail
    }
}

public enum ReferenceFinder {
    public static func references(to target: ReferenceTarget, rules: [Rule], appGroups: [AppGroup] = [], profiles: [Profile] = [],
                                  blocklists: [Blocklist] = [], settings: AppSettings? = nil) -> [Reference] {
        var found: [Reference] = []
        func rule(_ rule: Rule, _ detail: String) {
            found.append(Reference(holder: .rule(rule.id), holderName: rule.displayName(appGroups: appGroups), detail: detail))
        }
        switch target {
        case .appGroup(let id):
            for r in rules {
                if case .group(let g) = r.condition.app, g == id { rule(r, tr("application")) }
                if r.extras?.appGroupID == id { rule(r, tr("adds the application to the group")) }
            }
        case .tag(let tag):
            let tag = AppGroup.normalizedTag(tag)
            for r in rules { if case .tag(let t) = r.condition.app, t == tag { rule(r, tr("application")) } }
        case .hostGroup(let id):
            for r in rules {
                if case .group(let g) = r.condition.server, g == id { rule(r, tr("server")) }
                if r.extras?.hostGroupID == id { rule(r, tr("adds the server to the group")) }
            }
        case .portGroup(let id):
            for r in rules { if case .group(let g) = r.condition.port, g == id { rule(r, tr("port")) } }
        case .ruleGroup(let id):
            for r in rules where r.groupID == id { rule(r, tr("in the group")) }
            for p in profiles where p.enabledGroupIDs.contains(id) {
                found.append(Reference(holder: .profile(p.id), holderName: p.name, detail: tr("group switched on")))
            }
        case .profile(let id):
            if settings?.callProfileID == id {
                found.append(Reference(holder: .setting("Calls"), holderName: tr("Calls"), detail: tr("profile used during a call")))
            }
        case .blocklist(let id):
            for r in rules where r.exceptionForBlocklistID == id { rule(r, tr("exception to the list")) }
            for p in profiles where p.enabledBlocklistIDs.contains(id) {
                found.append(Reference(holder: .profile(p.id), holderName: p.name, detail: tr("list switched on")))
            }
        case .schedule(let id):
            for r in rules where r.scheduleID == id { rule(r, tr("schedule")) }
            for g in appGroups where g.scheduleID == id {
                found.append(Reference(holder: .appGroup(g.id), holderName: g.name, detail: tr("application group schedule")))
            }
            for p in profiles where p.scheduleID == id {
                found.append(Reference(holder: .profile(p.id), holderName: p.name, detail: tr("profile schedule")))
            }
        }
        return found
    }
}
