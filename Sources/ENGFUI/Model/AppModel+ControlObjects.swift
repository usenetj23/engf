import Foundation
import ENGFCore

extension AppModel {
    static let controlMaximumName = 100

    func controlObjects(_ call: ControlCall) throws -> String {
        switch call.path[0] {
        case "group": return try controlRuleGroups(call)
        case "tag": return try controlTags(call)
        case "appgroup": return try controlAppGroups(call)
        case "hostgroup": return try controlHostGroups(call)
        case "portgroup": return try controlPortGroups(call)
        default: return try controlSchedules(call)
        }
    }

    func controlName(_ text: String, among others: [String], _ kind: String) throws -> String {
        let name = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.count <= Self.controlMaximumName else {
            throw ControlFailure.usage("The name of a \(kind) has 1 to \(Self.controlMaximumName) characters.")
        }
        guard !others.contains(where: { $0.caseInsensitiveCompare(name) == .orderedSame }) else {
            throw ControlFailure(message: "A \(kind) called \(ControlOutput.line(name)) exists.")
        }
        return name
    }

    private func controlRuleGroups(_ call: ControlCall) throws -> String {
        switch call.path[1] {
        case "list":
            return ControlOutput.table(columns: ["name", "enabled", "color", "rules", "id"], rows: groups.map { group in
                [.text(group.name), .flag(group.isEnabled), .text(group.color.rawValue),
                 .number(Int64(rules.count { $0.groupID == group.id })), .text(group.id.uuidString)]
            }, json: call.json)
        case "add":
            let name = try controlName(call.arguments[0], among: groups.map(\.name), "rule group")
            try ReservedText.check(group: nil, name)
            guard let color = call.option("color").map({ GroupColor(rawValue: $0) }) ?? nextGroupColor else {
                throw ControlFailure.usage("--color is one of \(GroupColor.allCases.map(\.rawValue).joined(separator: ", ")).")
            }
            return "added \(addGroup(name: name, color: color).id.uuidString)"
        case "rename":
            var group = try controlFind(groups, call.arguments[0], "rule group", name: \.name)
            guard !BuiltInRules.isBuiltIn(groupID: group.id) else { throw ControlFailure(message: "A built-in group cannot be renamed.") }
            let old = group.name
            group.name = try controlName(call.arguments[1], among: groups.filter { $0.id != group.id }.map(\.name), "rule group")
            try ReservedText.check(group: old, group.name)
            updateGroup(group)
            return "renamed to \(ControlOutput.line(group.name))"
        default:
            let group = try controlFind(groups, call.arguments[0], "rule group", name: \.name)
            guard !BuiltInRules.isBuiltIn(groupID: group.id) else { throw ControlFailure(message: "A built-in group cannot be deleted.") }
            guard groups.count > 1 else { throw ControlFailure(message: "The last rule group cannot be deleted.") }
            let count = rules.count { $0.groupID == group.id }
            deleteGroup(group.id)
            return "deleted \(ControlOutput.line(group.name)) and \(count) rules"
        }
    }


    private func controlTags(_ call: ControlCall) throws -> String {
        if call.path[1] == "list" {
            return ControlOutput.table(columns: ["tag", "groups", "rules"], rows: appTags.map { tag in
                [.text(tag), .number(Int64(appGroups(tagged: tag).count)), .number(Int64(rules(targetingTag: tag).count))]
            }, json: call.json)
        }
        let group = try controlFind(appGroups, call.arguments[0], "application group", name: \.name)
        guard call.options["tags"] != nil || call.options["category"] != nil else {
            throw ControlFailure.usage("Give --tags, --category or both.")
        }
        let tags = try call.option("tags").map(Self.controlList) ?? group.tags
        guard tags.count <= AppGroup.maxTags, tags.allSatisfy({ $0.count <= AppGroup.maxTagLength }) else {
            throw ControlFailure.usage("At most \(AppGroup.maxTags) tags of \(AppGroup.maxTagLength) characters.")
        }
        setAppGroup(group.id, category: call.option("category") ?? group.category, tags: tags)
        return "tags of \(ControlOutput.line(group.name)): \(appGroups.first { $0.id == group.id }?.tags.map(ControlOutput.line).joined(separator: ",") ?? "")"
    }

    private func controlAppGroups(_ call: ControlCall) throws -> String {
        switch call.path[1] {
        case "list":
            return ControlOutput.table(columns: ["name", "members", "category", "tags", "id"], rows: appGroups.map { group in
                [.text(group.name), .number(Int64(group.members.count)), .text(group.category),
                 .list(group.tags.map { .text($0) }), .text(group.id.uuidString)]
            }, json: call.json)
        case "show":
            let group = try controlFind(appGroups, call.arguments[0], "application group", name: \.name)
            return ControlOutput.record([
                ("name", .text(group.name)), ("id", .text(group.id.uuidString)), ("category", .text(group.category)),
                ("tags", .list(group.tags.map { .text($0) })), ("schedule", group.scheduleID.map { .text(scheduleName($0)) } ?? .none),
                ("members", .list(group.members.map { .text($0.name) })),
            ], json: call.json)
        case "add":
            let name = try controlName(call.arguments[0], among: appGroups.map(\.name), "application group")
            let members = try Self.controlList(call.option("apps") ?? "").map { try controlApp($0).ref() }
            return try controlAdded(addAppGroup(name: name, members: members), to: appGroups)
        case "delete":
            let group = try controlFind(appGroups, call.arguments[0], "application group", name: \.name)
            guard deleteAppGroup(group.id, deletingRules: false) else {
                throw ControlFailure(message: "Rules use \(ControlOutput.line(group.name)). Delete or change them first.")
            }
            return "deleted \(ControlOutput.line(group.name))"
        case "add-app":
            var group = try controlFind(appGroups, call.arguments[0], "application group", name: \.name)
            let app = try controlApp(call.arguments[1])
            guard !group.contains(app) else { throw ControlFailure(message: "\(ControlOutput.line(app.name)) is already in \(ControlOutput.line(group.name)).") }
            group.members.append(app.ref())
            updateAppGroup(group)
            return "\(ControlOutput.line(app.name)) added to \(ControlOutput.line(group.name))"
        default:
            var group = try controlFind(appGroups, call.arguments[0], "application group", name: \.name)
            let wanted = call.arguments[1].lowercased()
            let before = group.members.count
            group.members.removeAll { $0.name.lowercased() == wanted || $0.bundleID?.lowercased() == wanted }
            guard group.members.count < before else { throw ControlFailure.notFound("\(ControlOutput.line(group.name)) has no member called \(ControlOutput.line(call.arguments[1])).") }
            updateAppGroup(group)
            return "removed from \(ControlOutput.line(group.name))"
        }
    }

    func controlApp(_ text: String) throws -> AppIdentity {
        let found = knownApps(matching: text, exactly: true)
        guard let first = found.first else { throw ControlFailure.notFound("No recorded application is called \(ControlOutput.line(text)).") }
        guard found.count == 1 else { throw ControlFailure(message: "More than one application is called \(ControlOutput.line(text)). Use its bundle identifier.") }
        return first
    }


    private func controlHostGroups(_ call: ControlCall) throws -> String {
        switch call.path[1] {
        case "list":
            return ControlOutput.table(columns: ["name", "kind", "entries", "ports", "rules", "id"], rows: hostGroups.map { group in
                [.text(group.name), .text(group.kind.rawValue), .number(Int64(group.entries.count)), .list(group.ports.map { .text($0) }),
                 .number(Int64(rules(targetingHostGroup: group.id).count)), .text(group.id.uuidString)]
            }, json: call.json)
        case "show":
            let group = try controlFind(hostGroups, call.arguments[0], "host group", name: \.name)
            return ControlOutput.record([
                ("name", .text(group.name)), ("id", .text(group.id.uuidString)), ("kind", .text(group.kind.rawValue)),
                ("entries", .list(group.entries.map { .text($0) })), ("ports", .list(group.ports.map { .text($0) })),
                ("patterns", .number(Int64(group.patterns.count))),
            ], json: call.json)
        case "add":
            let name = try controlName(call.arguments[0], among: hostGroups.map(\.name), "host group")
            guard let kind = HostGroup.Kind(rawValue: call.option("kind") ?? "group") else {
                throw ControlFailure.usage("--kind is group, host, network, range or application.")
            }
            let entries = try Self.controlList(call.option("entries") ?? ""), ports = try Self.controlList(call.option("ports") ?? "")
            guard kind == .application || ports.isEmpty else { throw ControlFailure.usage("--ports is for an own application only.") }
            try controlCheck(HostGroup(name: name, entries: entries, kind: kind, ports: ports))
            return try controlAdded(addHostGroup(name: name, entries: entries, kind: kind, ports: ports), to: hostGroups)
        case "set":
            var group = try controlFind(hostGroups, call.arguments[0], "host group", name: \.name)
            guard call.options["entries"] != nil || call.options["ports"] != nil else { throw ControlFailure.usage("Give --entries, --ports or both.") }
            if let entries = call.option("entries") { group.entries = try Self.controlList(entries) }
            if let ports = call.option("ports") {
                guard group.kind == .application else { throw ControlFailure.usage("--ports is for an own application only.") }
                group.ports = try Self.controlList(ports)
            }
            try controlCheck(group)
            updateHostGroup(group)
            return "changed \(ControlOutput.line(group.name))"
        default:
            let group = try controlFind(hostGroups, call.arguments[0], "host group", name: \.name)
            guard deleteHostGroup(group.id, deletingRules: false) else { throw ControlFailure(message: "Rules use \(ControlOutput.line(group.name)). Delete or change them first.") }
            return "deleted \(ControlOutput.line(group.name))"
        }
    }

    func controlCheck(_ group: HostGroup) throws {
        guard group.isWellFormed else {
            throw ControlFailure.usage("An entry or port is not valid for a \(group.kind.title.lowercased()). Nothing was changed.")
        }
    }

    private func controlPortGroups(_ call: ControlCall) throws -> String {
        switch call.path[1] {
        case "list":
            return ControlOutput.table(columns: ["name", "entries", "rules", "id"], rows: portGroups.map { group in
                [.text(group.name), .list(group.entries.map { .text($0) }), .number(Int64(rules(targetingPortGroup: group.id).count)),
                 .text(group.id.uuidString)]
            }, json: call.json)
        case "show":
            let group = try controlFind(portGroups, call.arguments[0], "port group", name: \.name)
            return ControlOutput.record([("name", .text(group.name)), ("id", .text(group.id.uuidString)),
                                         ("entries", .list(group.entries.map { .text($0) }))], json: call.json)
        case "add":
            let name = try controlName(call.arguments[0], among: portGroups.map(\.name), "port group")
            let entries = try controlPorts(call.option("entries") ?? "")
            return try controlAdded(addPortGroup(name: name, entries: entries), to: portGroups)
        case "set":
            var group = try controlFind(portGroups, call.arguments[0], "port group", name: \.name)
            guard let entries = call.option("entries") else { throw ControlFailure.usage("Give --entries.") }
            group.entries = try controlPorts(entries)
            updatePortGroup(group)
            return "changed \(ControlOutput.line(group.name))"
        default:
            let group = try controlFind(portGroups, call.arguments[0], "port group", name: \.name)
            guard deletePortGroup(group.id, deletingRules: false) else { throw ControlFailure(message: "Rules use \(ControlOutput.line(group.name)). Delete or change them first.") }
            return "deleted \(ControlOutput.line(group.name))"
        }
    }

    func controlPorts(_ text: String) throws -> [String] {
        let entries = try Self.controlList(text)
        guard entries.count <= PortGroup.maxEntries, entries.allSatisfy(PortGroup.isValid) else {
            throw ControlFailure.usage("A port entry is not valid. Use 443, 8000-8100, tcp:8443, 5060/udp or a service name.")
        }
        return entries
    }

    private func controlAdded<Item: LiveSetupItem>(_ item: Item, to list: [Item]) throws -> String {
        guard list.contains(where: { $0.id == item.id }) else { throw ControlFailure(message: "Nothing was added: there are too many, or eNGF has to be opened again.") }
        return "added \(item.id.uuidString)"
    }


    private func controlSchedules(_ call: ControlCall) throws -> String {
        switch call.path[1] {
        case "list":
            return ControlOutput.table(columns: ["name", "days", "windows", "id"], rows: schedules.map { schedule in
                [.text(schedule.name), .text(ControlValues.weekdayText(schedule.weekdays)),
                 .list(schedule.windows.map { .text(ControlValues.windowText($0)) }), .text(schedule.id.uuidString)]
            }, json: call.json)
        case "add":
            let name = try controlName(call.arguments[0], among: schedules.map(\.name), "schedule")
            let parts = try controlScheduleParts(call)
            var schedule = addSchedule(name: name)
            let added = try controlAdded(schedule, to: schedules)
            if let days = parts.days { schedule.weekdays = days }
            if let windows = parts.windows { schedule.windows = windows }
            updateSchedule(schedule)
            return added
        case "set":
            var schedule = try controlFind(schedules, call.arguments[0], "schedule", name: \.name)
            guard call.options["days"] != nil || call.options["windows"] != nil else { throw ControlFailure.usage("Give --days, --windows or both.") }
            let parts = try controlScheduleParts(call)
            if let days = parts.days { schedule.weekdays = days }
            if let windows = parts.windows { schedule.windows = windows }
            updateSchedule(schedule)
            return "changed \(ControlOutput.line(schedule.name))"
        default:
            let schedule = try controlFind(schedules, call.arguments[0], "schedule", name: \.name)
            guard deleteSchedule(schedule.id) else {
                throw ControlFailure(message: "\(ControlOutput.line(schedule.name)) is used by \(scheduleUses(schedule.id).map(ControlOutput.line).joined(separator: ", ")).")
            }
            return "deleted \(ControlOutput.line(schedule.name))"
        }
    }

    func controlScheduleParts(_ call: ControlCall) throws -> (days: Set<Int>?, windows: [Schedule.Window]?) {
        var days: Set<Int>?, windows: [Schedule.Window]?
        if let text = call.option("days") {
            guard let parsed = ControlValues.weekdays(text) else { throw ControlFailure.usage("--days is a list such as mon,tue,fri, or all.") }
            days = parsed
        }
        if let text = call.option("windows") {
            guard let parsed = ControlValues.windows(text) else { throw ControlFailure.usage("--windows is a list such as 08:00-17:00,22:00-06:00.") }
            windows = parsed
        }
        return (days, windows)
    }
}
