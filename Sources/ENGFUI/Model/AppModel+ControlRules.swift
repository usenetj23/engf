import AppKit
import ENGFCore

extension AppModel {
    func controlRules(_ call: ControlCall, payload: String?) throws -> String {
        switch call.path[1] {
        case "list": return controlRuleList(call)
        case "show": return try controlRuleShow(controlFind(rules, call.arguments[0], "rule", name: \.name), json: call.json)
        case "add": return try controlRuleAdd(payload ?? "", json: call.json)
        case "edit": return try controlRuleEdit(call, payload: payload)
        case "enable", "disable":
            let rule = try controlFind(rules, call.arguments[0], "rule", name: \.name)
            setRuleEnabled(rule.id, call.path[1] == "enable")
            return "\(rule.id.uuidString) is \(call.path[1] == "enable" ? "on" : "off")"
        case "delete":
            let rule = try controlFind(rules, call.arguments[0], "rule", name: \.name)
            guard deleteRule(rule.id) else { throw ControlFailure(message: "The rule was not deleted.") }
            return "deleted \(rule.id.uuidString)"
        case "move": return try controlRuleMove(call)
        default: return try controlRuleImport(payload ?? "")
        }
    }

    private func controlRuleList(_ call: ControlCall) -> String {
        let wantedGroup = call.option("group")
        let wantedAction = call.option("action")
        let text = call.option("text")?.lowercased()
        let shown = rules.filter { rule in
            (wantedGroup.map { group(id: rule.groupID)?.name.caseInsensitiveCompare($0) == .orderedSame } ?? true)
                && (wantedAction.map { rule.action.rawValue == $0 || ($0 == "continue" && rule.action == .pass) } ?? true)
                && (text.map { rule.name.lowercased().contains($0) || rule.notes.lowercased().contains($0) || rule.summaryForCommandLine.lowercased().contains($0) } ?? true)
        }
        let rows = shown.map { rule -> [ControlValue] in
            [.text(rule.id.uuidString), .text(rule.action.rawValue), .flag(rule.isEnabled), .flag(rule.isPriority),
             .text(group(id: rule.groupID)?.name ?? ""), .text(rule.name), ControlValue(json: rule.conditionObject)]
        }
        return ControlOutput.table(columns: ["id", "action", "enabled", "priority", "group", "name", "condition"], rows: rows, json: call.json)
    }

    private func controlRuleShow(_ rule: Rule, json: Bool) -> String {
        ControlOutput.record([
            ("id", .text(rule.id.uuidString)), ("name", .text(rule.name)), ("notes", .text(rule.notes)),
            ("action", .text(rule.action.rawValue)), ("enabled", .flag(rule.isEnabled)), ("priority", .flag(rule.isPriority)),
            ("group", .text(group(id: rule.groupID)?.name ?? "")), ("lifetime", .text(lifetimeText(of: rule))),
            ("schedule", rule.scheduleID.map { .text(scheduleName($0)) } ?? .none),
            ("unapproved", .flag(rule.isUnapproved)), ("builtIn", .flag(BuiltInRules.isBuiltIn(ruleID: rule.id))),
            ("created", Self.controlDate(rule.createdAt)), ("modified", Self.controlDate(rule.modifiedAt)),
            ("lastMatched", Self.controlDate(rule.lastMatchedAt)), ("matches", .number(Int64(rule.matchCount))),
            ("details", .list(pasteDetails(of: rule).map { .text($0) })), ("condition", ControlValue(json: rule.conditionObject)),
        ], json: json)
    }

    private func controlShortRules(_ text: String) throws -> [Rule] {
        let context = shortRuleContext(application: Self.controlApplication)
        let content: RulePaste.Content
        do { content = try RulePaste.parse(text, shortRule: context.rule) } catch { throw ControlFailure.usage(error.localizedDescription) }
        guard case .short(let rules) = content else {
            throw ControlFailure.usage("That is an export file: use rules import. rules add takes the short form.")
        }
        return rules
    }

    private static func controlApplication(_ written: String) -> AppRef? {
        let url = written.hasPrefix("/") ? URL(fileURLWithPath: written) : NSWorkspace.shared.urlForApplication(withBundleIdentifier: written)
        guard let url, FileManager.default.fileExists(atPath: url.path) else { return nil }
        return AppCatalog.candidate(forFileAt: url)?.ref()
    }

    private func controlRuleAdd(_ text: String, json: Bool) throws -> String {
        let pasted = try controlShortRules(text)
        guard defaultGroup != nil || pasted.contains(where: { group(id: $0.groupID) != nil }) else {
            throw ControlFailure(message: "There is no rule group. Create one first.")
        }
        let added = pasteRules(pasted, anchor: nil)
        for rule in added where rule.action == .deny { putAboveAllow(rule, addedWith: added) }
        if json { return ControlOutput.encode(["added": added.map(\.id.uuidString), "skipped": pasted.count - added.count] as [String: Any]) }
        return added.isEmpty ? "nothing added, the rules are already here" : added.map(\.id.uuidString).joined(separator: "\n")
    }

    private func putAboveAllow(_ rule: Rule, addedWith added: [Rule]) {
        guard isTopToBottom, let ref = rule.appRef, rule.condition.direction != .incoming, case .single(let port) = rule.condition.port,
              !added.contains(where: { $0.action != .deny && $0.condition.app == rule.condition.app }) else { return }
        let isSame = { (app: AppIdentity) in ref.bundleID.map { $0 == app.bundleID } ?? (ref.path == app.path) }
        let host: String?, address: String?
        switch rule.condition.server {
        case .host(let name), .domain(let name):
            host = name
            address = connections.first { isSame($0.app) && $0.endpoint.host == name }?.endpoint.ip
        case .cidr(let range): (host, address) = (nil, "\(range.network)")
        default: return
        }
        guard let app = connections.first(where: { isSame($0.app) })?.app else { return }
        for transport in [TransportProtocol.tcp, .udp] where rule.condition.transport.matches(transport) {
            let request = ConnectionRequest(app: app, host: host, ip: address, port: port, transport: transport)
            ensureDecides(rule, for: request)
        }
    }

    private func controlRuleEdit(_ call: ControlCall, payload: String?) throws -> String {
        var rule = try controlFind(rules, call.arguments[0], "rule", name: \.name)
        guard !BuiltInRules.isBuiltIn(ruleID: rule.id) else { throw ControlFailure(message: "A built-in rule cannot be edited.") }
        guard payload != nil || !call.options.isEmpty else { throw ControlFailure.usage("Nothing to change. Give an option or --file.") }
        if let payload {
            let replacement = try controlShortRules(payload)
            guard replacement.count == 1 else { throw ControlFailure.usage("--file for rules edit holds exactly one rule.") }
            var next = replacement[0]
            let names = (try? JSONSerialization.jsonObject(with: Data(payload.utf8))) as? [String: Any]
            next.id = rule.id; next.createdAt = rule.createdAt; next.matchCount = rule.matchCount
            next.lastMatchedAt = rule.lastMatchedAt; next.sortOrder = rule.sortOrder; next.isUnapproved = rule.isUnapproved
            next.isAutomaticBlock = rule.isAutomaticBlock
            if names?["group"] == nil { next.groupID = rule.groupID }
            rule = next
        }
        if let name = call.option("name") { rule.name = name }
        if let notes = call.option("notes") { rule.notes = notes }
        if let word = call.option("action") {
            guard let action = ["allow": RuleAction.allow, "deny": .deny, "ask": .ask, "continue": .pass][word] else {
                throw ControlFailure.usage("--action is allow, deny, ask or continue.")
            }
            rule.action = action
        }
        if let on = try controlFlag(call, "priority") { rule.isPriority = on }
        if let on = try controlFlag(call, "enabled") { rule.isEnabled = on }
        updateRule(rule)
        return "changed \(rule.id.uuidString)"
    }

    private func controlRuleMove(_ call: ControlCall) throws -> String {
        let rule = try controlFind(rules, call.arguments[0], "rule", name: \.name)
        guard !BuiltInRules.isBuiltIn(ruleID: rule.id) else { throw ControlFailure(message: "A built-in rule cannot be moved.") }
        guard (call.option("group") == nil) != (call.option("before") == nil) else {
            throw ControlFailure.usage("Give --group <name> or --before <rule>.")
        }
        if let name = call.option("group") {
            let target = try controlFind(groups, name, "rule group", name: \.name)
            moveRule(rule.id, toGroup: target.id)
            return "moved \(rule.id.uuidString) to \(target.name)"
        }
        let anchor = try controlFind(rules, call.option("before") ?? "", "rule", name: \.name)
        guard anchor.id != rule.id else { throw ControlFailure.usage("A rule cannot go before itself.") }
        var place = section(anchor.id)
        checkSection: if isTopToBottom {
            var joined = rule
            joined.groupID = anchor.groupID
            let holder = ruleSeparators.holder(for: joined), target = ruleSeparators.holder(for: anchor)
            if let holder, holder.automatic != nil, holder.id != target?.id {
                throw ControlFailure(message: "The section \(holder.name) holds this rule; it can only be moved within it.")
            }
            if let target, target.automatic != nil, holder?.id != target.id {
                place = nil
                guard evaluationOrder?.first(where: { section($0) == target.id }) != anchor.id else { break checkSection }
                throw ControlFailure(message: "The section \(target.name) takes its rules by itself; this rule cannot be moved into it.")
            }
        }
        if anchor.groupID != rule.groupID { moveRule(rule.id, toGroup: anchor.groupID) }
        if isTopToBottom {
            moveInOrder([rule.id], before: anchor.id, separator: place)
            if let order = evaluationOrder, let at = order.firstIndex(of: rule.id), let before = order.firstIndex(of: anchor.id), at > before {
                return "\(rule.id.uuidString) is in \(group(id: anchor.groupID)?.name ?? "") but stays below \(anchor.id.uuidString): Keep at Bottom decides its place"
            }
        } else if let target = group(id: anchor.groupID) {
            var ordered = rules(in: target).filter { $0.id != rule.id }
            guard let at = ordered.firstIndex(where: { $0.id == anchor.id }), let moved = self.rule(id: rule.id) else { return "moved" }
            ordered.insert(moved, at: at)
            for (position, item) in ordered.enumerated() { if let i = index(ofRule: item.id) { rules[i].sortOrder = position } }
            persist(.rules(ordered.compactMap { self.rule(id: $0.id) }))
        }
        return "moved \(rule.id.uuidString) before \(anchor.id.uuidString)"
    }

    private func controlRuleImport(_ text: String) throws -> String {
        let summary: RulesImportSummary
        do { summary = try importRules(from: Data(text.utf8), mode: .merge) } catch { throw ControlFailure.usage(error.localizedDescription) }
        return "added \(summary.addedRules) rules and \(summary.addedGroups) groups, skipped \(summary.skippedRules)"
            + (summary.evaluationNote.map { "\n\($0)" } ?? "")
    }
}

extension Rule {
    var conditionObject: Any {
        let data = (try? JSONEncoder().encode(condition)) ?? Data()
        return (try? JSONSerialization.jsonObject(with: data)) ?? [String: Any]()
    }

    var summaryForCommandLine: String { condition.summaryForCommandLine }
}
