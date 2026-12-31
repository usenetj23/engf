import Foundation
import ENGFCore

extension AppModel {
    struct ControlObjects {
        var rules: [Rule], groups: [RuleGroup], sections: [RuleSeparator]
        var appGroups: [AppGroup], hostGroups: [HostGroup], portGroups: [PortGroup]
        var schedules: [Schedule], blocklists: [Blocklist]

        func adding(_ archive: RulesArchive) -> ControlObjects {
            var all = self
            all.groups += archive.groups
            all.appGroups += archive.appGroups
            all.hostGroups += archive.hostGroups ?? []
            all.portGroups += archive.portGroups ?? []
            all.schedules += archive.schedules ?? []
            return all
        }
    }

    var controlObjects: ControlObjects {
        ControlObjects(rules: rules, groups: groups, sections: ruleSeparators, appGroups: appGroups, hostGroups: hostGroups, portGroups: portGroups,
                       schedules: schedules, blocklists: blocklists)
    }

    static func controlQuoted(_ name: String) -> String {
        tr("“\(controlPlain(name))”")
    }

    private static let quotes = Set("\"“”„‟«»‹›「」『』｢｣＂❝❞❠〝〞〟″‶ʺ˝ˮ״🙶🙷🙸".unicodeScalars)

    static func controlPlain(_ name: String, limit: Int = 60) -> String {
        ControlApproval.line(String(String.UnicodeScalarView(name.unicodeScalars.filter { !quotes.contains($0) })), limit: limit, marksHidden: true)
    }


    static func controlHoldsBack(_ rule: Rule) -> Bool {
        rule.action != .allow || rule.scheduledAction != nil || rule.routeVia != nil || rule.vpn != nil || rule.exitCountry != nil
    }

    static func controlWidestFirst(_ rules: [Rule]) -> [Rule] {
        func width(_ rule: Rule) -> Int {
            let isNarrowServer = switch rule.condition.server {
            case .host, .domain: true
            case .cidr(let range): range.isSingleAddress
            default: false
            }
            let isNarrowApp = if case .app = rule.condition.app { true } else { false }
            return (isNarrowServer ? 0 : 2) + (isNarrowApp ? 0 : 1)
        }
        return rules.enumerated().sorted { (width($1.element), $0.offset) < (width($0.element), $1.offset) }.map(\.element)
    }

    func controlRuleLines(_ listed: [Rule], in setup: ControlObjects? = nil, isNamed: Bool = true, isComplete: Bool = false,
                          lifetimePhrase: String? = nil) -> [String] {
        let objects = setup ?? controlObjects
        return Self.controlWidestFirst(listed).flatMap { rule -> [String] in
            var shown = rule
            shown.condition.app = Self.withQuotedName(rule.condition.app)
            shown.condition.via = rule.condition.via.map(Self.withQuotedName)
            let sentence = RuleSentence.make(shown, appGroups: quotedAppGroups(in: objects), lifetimePhrase: lifetimePhrase, routeText: routeText,
                                             serverText: { [self] in controlServerText($0, in: objects) })
            return [sentence] + (isNamed ? nameLines(of: rule, in: objects) : []) + programLines(rule.condition, in: objects)
                + serverLines(rule.condition, in: objects) + moreLines(of: rule, in: objects)
                + [rule.unknownConditionProblem].compactMap(\.self) + (isComplete ? otherLines(of: rule) : [])
        }
    }

    private func nameLines(of rule: Rule, in objects: ControlObjects) -> [String] {
        let group = objects.groups.first { $0.id == rule.groupID }?.title
        return (rule.name.isEmpty ? [] : [tr("Name: \(Self.controlQuoted(rule.name))")])
            + (group.map { [tr("Group: \(Self.controlQuoted($0))")] } ?? [])
    }

    private func programLines(_ condition: RuleCondition, in objects: ControlObjects) -> [String] {
        var lines: [String]
        switch condition.app {
        case .any, .appleServices, .developer: lines = []
        case .app(let ref): lines = [Self.controlProgram(ref)]
        case .group(let id): lines = objects.appGroups.first { $0.id == id }.map { [Self.controlMembers($0)] } ?? []
        case .tag(let tag): lines = objects.appGroups.filter { $0.tags.contains(tag) }.map(Self.controlMembers)
        }
        if case .developer(let developer) = condition.app { lines.append(tr("Team ID: \(developer.teamID)")) }
        if let via = condition.via { lines.append(Self.controlProgram(via)) }
        if let script = condition.script { lines.append(tr("Script: \(script.path)")) }
        return lines
    }

    private func serverLines(_ condition: RuleCondition, in objects: ControlObjects) -> [String] {
        var lines: [String] = []
        if case .group(let id) = condition.server, let group = objects.hostGroups.first(where: { $0.id == id }) {
            lines.append(Self.controlContents(group))
        }
        if case .group(let id) = condition.port {
            lines += objects.portGroups.filter { $0.id == id }.map(Self.controlContents)
        }
        return lines
    }

    private func moreLines(of rule: Rule, in objects: ControlObjects) -> [String] {
        var lines: [String] = []
        if rule.isPriority { lines.append(tr("Priority rule")) }
        if !rule.isEnabled { lines.append(tr("Turned off")) }
        if let id = rule.exceptionForBlocklistID {
            lines.append(tr("Exception to the blocklist “\(Self.controlPlain(objects.blocklists.first { $0.id == id }?.name ?? "?"))”"))
        }
        if let id = rule.scheduleID {
            let named = scheduleText(id, in: objects)
            lines.append(rule.scheduledAction.map { tr("Schedule: \(named), \($0.title) during it") } ?? tr("Schedule: \(named), applies only then"))
        }
        if let id = objects.sections.holder(for: rule)?.scheduleID { lines.append(tr("Schedule: \(scheduleText(id, in: objects)), applies only then")) }
        if rule.extras?.capture == true { lines.append(tr("Save packet capture")) }
        if let id = rule.extras?.hostGroupID, let group = objects.hostGroups.first(where: { $0.id == id }) {
            lines.append(tr("Add server to \(Self.controlQuoted(group.name))"))
            lines += objects.rules.filter { $0.condition.server == .group(id) }.map { controlSentence($0, in: objects) }
        }
        if let id = rule.extras?.appGroupID, let group = objects.appGroups.first(where: { $0.id == id }) {
            lines.append(tr("Add application to \(Self.controlQuoted(group.name))"))
            lines += controlRules(naming: group, in: objects).map { controlSentence($0, in: objects) }
        }
        if rule.machineID != nil, isHere(rule.machineID) { lines.append(tr("Only on this Mac")) }
        return lines
    }

    private func otherLines(of rule: Rule) -> [String] {
        (rule.notes.isEmpty ? [] : [tr("Notes: \(tr("“\(Self.controlPlain(rule.notes, limit: Self.controlQuestionLength))”"))")])
            + (rule.blocksUnlessAllowed == true ? [tr("Block unless I allow")] : [])
            + (rule.extras?.alert == true ? [tr("Show notification")] : []) + (rule.extras?.sound.map { [tr("Play \($0)")] } ?? [])
    }

    func scheduleText(_ id: UUID, in objects: ControlObjects) -> String {
        objects.schedules.first { $0.id == id }.map { "\(Self.controlQuoted($0.name)), \($0.summary())" } ?? tr("Missing schedule")
    }

    private func controlSentence(_ rule: Rule, in objects: ControlObjects) -> String {
        controlRuleLines([rule], in: objects, isNamed: false)[0]
    }

    func controlLostLines(_ gone: [Rule], in setup: ControlObjects? = nil, denies limit: Int = ControlRoom.denies) -> [String] {
        let objects = setup ?? controlObjects
        let blocking = gone.filter(Self.controlHoldsBack)
        let denies = blocking.filter(RuleTightening.onlyBlocks).sorted { $0.createdAt < $1.createdAt }
        let count = denies.count > limit && limit > 0 ? tr("Deny rules: \(denies.count), among them:") : tr("Deny rules: \(denies.count)")
        return controlRuleLines(blocking.filter { !RuleTightening.onlyBlocks($0) }, in: objects, isNamed: false) + [count]
            + denies.prefix(limit).map { controlSentence($0, in: objects) }
    }


    func controlRules(naming group: AppGroup, in setup: ControlObjects? = nil) -> [Rule] {
        (setup?.rules ?? rules).filter { rule in
            switch rule.condition.app {
            case .group(let id): id == group.id
            case .tag(let tag): group.tags.contains(tag)
            default: false
            }
        }
    }

    private func quotedAppGroups(in objects: ControlObjects) -> [AppGroup] {
        objects.appGroups.map { group in
            var plain = group
            plain.name = Self.controlPlain(group.name)
            return plain
        }
    }

    private func controlServerText(_ server: ServerMatcher, in objects: ControlObjects) -> String {
        guard case .group(let id) = server else { return server.phrase }
        guard let group = objects.hostGroups.first(where: { $0.id == id }) else { return tr("Missing host group") }
        return tr("the network object named “\(Self.controlPlain(group.name))”")
    }

    private static func withQuotedName(_ ref: AppRef) -> AppRef { AppRef(name: controlQuoted(AppDisplayName.resolve(ref))) }

    private static func withQuotedName(_ app: AppMatcher) -> AppMatcher {
        switch app {
        case .app(let ref): .app(withQuotedName(ref))
        case .developer(let developer): .developer(DeveloperRef(teamID: developer.teamID, name: controlQuoted(developer.name)))
        case .any, .group, .tag, .appleServices: app
        }
    }

    static func controlProgram(_ ref: AppRef) -> String {
        let how = switch ref.identifyBy {
        case .signature: tr("Identified by signature")
        case .path: ref.pinnedHash == nil ? tr("Identified by path") : tr("Identified by path, this version only") + (ref.pinnedHash.map { " (\($0))" } ?? "")
        }
        let details = [ref.bundleID.map { tr("Bundle ID: \($0)") }, ref.teamID.map { tr("Team ID: \($0)") } ?? tr("no Team ID"), ref.path.map { tr("Path: \($0)") }]
        return "\(controlQuoted(ref.name)): \(([how] + details.compactMap(\.self)).joined(separator: ", "))"
    }

    static func controlMembers(_ group: AppGroup) -> String {
        contents(of: group.name, group.members.map { "(\(controlProgram($0)))" })
    }

    static func controlContents(_ group: HostGroup) -> String {
        let ports = group.ports.isEmpty ? [] : [tr("Ports: \(group.ports.joined(separator: ", "))")]
        return contents(of: group.name, group.entries + ports + group.patterns.map { "\(tr("Byte patterns")): \($0.direction.title) \($0.hex)" })
    }

    static func controlContents(_ group: PortGroup) -> String { contents(of: group.name, group.entries) }

    private static func contents(of name: String, _ entries: [String]) -> String {
        "\(controlQuoted(name)): \(entries.isEmpty ? tr("Empty") : entries.joined(separator: ", "))"
    }
}

enum ControlRoom {
    @TaskLocal static var denies = 0
}
