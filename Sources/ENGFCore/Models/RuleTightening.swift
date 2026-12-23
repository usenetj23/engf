import Foundation

public enum RuleTightening {
    public static func onlyTightens(_ current: Rule, to edited: Rule) -> Bool {
        var undone = edited
        if !current.isEnabled { undone.isEnabled = current.isEnabled }
        let routes = current.routeVia != nil || current.routeIfUnavailable != nil || current.routeFallback != nil
            || current.serviceClass != nil
        let toAsk = current.action == .allow && edited.action == .ask
        if isStricter(edited.action, than: current.action), !(toAsk && (routes || current.coversHelpers == true)) {
            undone.action = current.action
        }
        let action = current.action
        if action == .deny, undone.action == .deny, edited.isPriority { undone.isPriority = current.isPriority }
        if action == .allow, undone.action == .allow, !edited.isPriority, !routes { undone.isPriority = current.isPriority }
        if action == .deny, undone.action == .deny, lasts(edited.lifetime, atLeastAs: current.lifetime) {
            undone.lifetime = current.lifetime
        }
        return decisive(undone) == decisive(current)
    }

    public static func onlyTightens(_ current: RuleGroup, to edited: RuleGroup) -> Bool {
        var undone = edited
        undone.name = current.name
        undone.color = current.color
        undone.sortOrder = current.sortOrder
        if !current.isEnabled { undone.isEnabled = current.isEnabled }
        return undone == current
    }

    public static func onlyRenames(_ current: AppGroup, to edited: AppGroup) -> Bool {
        var undone = edited
        undone.name = current.name
        return undone == current
    }

    public static func onlyRenames(_ current: HostGroup, to edited: HostGroup) -> Bool {
        var undone = edited
        undone.name = current.name
        return undone == current
    }

    public static func onlyRenames(_ current: PortGroup, to edited: PortGroup) -> Bool {
        var undone = edited
        undone.name = current.name
        return undone == current
    }

    public static func onlyTightens(_ current: Profile, to edited: Profile) -> Bool {
        var undone = edited
        undone.name = current.name
        undone.symbolName = current.symbolName
        undone.sortOrder = current.sortOrder
        if edited.enabledGroupIDs.isSuperset(of: current.enabledGroupIDs) { undone.enabledGroupIDs = current.enabledGroupIDs }
        if edited.enabledBlocklistIDs.isSuperset(of: current.enabledBlocklistIDs) { undone.enabledBlocklistIDs = current.enabledBlocklistIDs }
        if ManagementPolicy.stricter(edited.mode, than: current.mode) { undone.mode = current.mode }
        if edited.incomingDefault == .deny { undone.incomingDefault = current.incomingDefault }
        if edited.trustsLocalNetwork == false { undone.trustsLocalNetwork = current.trustsLocalNetwork }
        return undone == current
    }

    static func isStricter(_ new: RuleAction, than old: RuleAction) -> Bool {
        new != .pass && old != .pass && new.strictness > old.strictness
    }

    static func lasts(_ new: RuleLifetime, atLeastAs old: RuleLifetime) -> Bool {
        switch (new, old) {
        case (.forever, _): true
        case (.until(let newEnd), .until(let oldEnd)): newEnd >= oldEnd
        default: new == old
        }
    }

    private static func decisive(_ rule: Rule) -> Rule {
        var kept = rule
        kept.name = ""
        kept.notes = ""
        kept.sortOrder = 0
        kept.isUnapproved = false
        kept.modifiedAt = nil
        kept.lastMatchedAt = nil
        kept.matchCount = 0
        return kept
    }
}
