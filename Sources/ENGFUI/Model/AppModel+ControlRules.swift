import AppKit
import ENGFCore

extension AppModel {
    func controlRules(_ call: ControlCall, payload: String?, short: [Rule]?) throws -> String {
        switch call.path[1] {
        case "list": return controlRuleList(call)
        case "show": return try controlRuleShow(controlFind(rules, call.arguments[0], "rule", name: \.name), json: call.json)
        case "add": return try controlRuleAdd(short ?? [], json: call.json)
        case "edit":
            let edited = try controlEdited(call, payload: payload, short: short)
            updateRule(edited.after)
            return "changed \(edited.after.id.uuidString)"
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

    func controlShort(_ call: ControlCall, payload: String?, from caller: ControlCaller?) async throws -> [Rule]? {
        switch call.path {
        case ["rules", "add"]:
            let rules = try await controlShortRules(payload ?? "", from: caller)
            for rule in rules { try ReservedText.check(nil, rule) }
            return rules
        case ["rules", "edit"]:
            guard let payload else { return nil }
            return try await controlShortRules(payload, from: caller)
        case ["rules", "import"]:
            guard let archive = try? RulesArchive.decode(Data((payload ?? "").utf8)) else { return nil }
            let known = Set(rules.map(\.id))
            for rule in archive.rules where !known.contains(rule.id) { try ReservedText.check(nil, rule) }
            for new in archive.groups where !groups.contains(where: { $0.id == new.id || $0.name == new.name }) { try ReservedText.check(group: nil, new.name) }
            return nil
        default: return nil
        }
    }

    private func controlShortRules(_ text: String, from caller: ControlCaller?) async throws -> [Rule] {
        let read: RulePaste.Text
        do { read = try RulePaste.read(text) } catch { throw ControlFailure.usage(error.localizedDescription) }
        let names = ControlNames(read)
        let left = names.isEmpty ? 0 : controlDesk.secondsToLookup(at: controlUptime(), for: caller?.programs ?? [])
        if left > 0 {
            throw ControlFailure(message: "The last lookup of programs took too long, so eNGF looks again in \(left) s at the earliest. Nothing was changed.", exit: ControlExit.tryLater)
        }
        let known: ControlPrograms
        switch await controlLookup.programs(names) {
        case .found(let programs): known = programs
        case .tookTooLong:
            controlDesk.stalled(at: controlUptime(), from: caller?.programs ?? [])
            throw ControlFailure(message: "eNGF could not look up the programs in time. Nothing was changed.", exit: ControlExit.tryLater)
        case .busy: throw ControlFailure(message: "eNGF is still looking up the programs of other commands. Nothing was changed, try again later.", exit: ControlExit.tryLater)
        }
        var context = shortRuleContext { known.programs[$0] ?? nil }
        context.script = { known.scripts[$0] ?? nil }
        context.codeHash = { known.hashes[$0] }
        let content: RulePaste.Content
        do { content = try RulePaste.parse(read, shortRule: context.rule) } catch { throw ControlFailure.usage(error.localizedDescription) }
        guard case .short(let rules) = content else {
            throw ControlFailure.usage("That is an export file: use rules import. rules add takes the short form.")
        }
        return rules
    }

    private func controlRuleAdd(_ pasted: [Rule], json: Bool) throws -> String {
        guard defaultGroup != nil || pasted.contains(where: { group(id: $0.groupID) != nil }) else {
            throw ControlFailure(message: "There is no rule group. Create one first.")
        }
        let fresh = newAmongPasted(pasted).count
        do { try requireRoom(for: fresh) } catch {
            throw ControlFailure(message: isSetupLost ? "eNGF cannot change rules now. Quit eNGF and open it again. Nothing was changed."
                                                      : "There are too many rules already. Nothing was changed.")
        }
        let added = pasteRules(pasted, anchor: nil)
        guard fresh == 0 || !added.isEmpty else { throw ControlFailure(message: "The rules could not be added: \(lastError?.message ?? "see the window of eNGF"). Nothing was changed.") }
        for rule in added where rule.action == .deny { suggestedRequests(rule, addedWith: added).forEach { ensureDecides(rule, for: $0) } }
        let blocked = placeExceptions(added)
        if json {
            var answer: [String: Any] = ["added": added.map(\.id.uuidString), "skipped": pasted.count - added.count]
            if !blocked.isEmpty { answer["stillBlocked"] = blocked.map { held in
                ["rule": held.rule.uuidString, "list": held.list].merging(held.obstacle.map { ["below": $0.uuidString] } ?? [:]) { first, _ in first }
            } }
            return ControlOutput.encode(answer)
        }
        let notes = blocked.map { held in
            "\(held.rule.uuidString) stays below the blocklist \(Self.controlPlain(held.list)), which still blocks this connection"
                + (held.obstacle.map { ": the rule \($0.uuidString) between them may stop it too" } ?? "")
        }
        return added.isEmpty ? "nothing added, the rules are already here" : (added.map(\.id.uuidString) + notes).joined(separator: "\n")
    }

    private struct HeldException { var rule: UUID, list: String, obstacle: UUID? }

    private func placeExceptions(_ added: [Rule]) -> [HeldException] {
        let wanted = added.filter { $0.action == .allow }.map { (rule: $0, requests: suggestedRequests($0, addedWith: added)) }.filter { !$0.requests.isEmpty }
        guard !wanted.isEmpty else { return [] }
        var configuration = engineConfiguration
        (configuration.pause, configuration.monitorOnly, configuration.vpnKillSwitch) = (nil, false, false)
        let engine = (evaluator as? CachedRuleEvaluator)?.engine(previewing: configuration) ?? RuleEngine(configuration)
        return wanted.compactMap { rule, requests in
            let place = { (id: UUID) in self.evaluationOrder?.firstIndex(of: id) ?? .max }
            let lists = requests.map { engine.evaluate($0) }.filter { $0.action == .deny && $0.matchedRuleID == nil }.compactMap(\.matchedBlocklistID)
            guard let top = lists.min(by: { place($0) < place($1) }), let list = blocklists.first(where: { $0.id == top }), place(top) < place(rule.id) else { return nil }
            let obstacle = folding.obstacle(to: rule, movingAbove: top, ignoring: Set(rules.filter { !$0.isEnabled }.map(\.id)))
            if section(rule.id) == nil, obstacle == nil { moveInOrder([rule.id], before: top, separator: section(top), by: .app) }
            return place(top) < place(rule.id) ? HeldException(rule: rule.id, list: list.name, obstacle: obstacle?.id) : nil
        }
    }

    private func suggestedRequests(_ rule: Rule, addedWith added: [Rule]) -> [ConnectionRequest] {
        guard isTopToBottom, rule.isEnabled || rule.action == .deny, let ref = rule.appRef, rule.condition.direction != .incoming, case .single(let port) = rule.condition.port,
              !added.contains(where: { ($0.action == .deny) != (rule.action == .deny) && $0.condition.app == rule.condition.app }) else { return [] }
        let isSame = { (app: AppIdentity) in ref.bundleID.map { $0 == app.bundleID } ?? (ref.path == app.path) }
        let host: String?, address: String?
        var aliases: [String: [String]] = [:]
        switch rule.condition.server {
        case .host(let name), .domain(let name):
            host = name
            address = connections.first { isSame($0.app) && $0.endpoint.host == name }?.endpoint.ip
            aliases = connections.first { isSame($0.app) && $0.endpoint.host == name && $0.verdict.matchedBlocklistID != nil }.map { ConnectionRequest($0).aliases } ?? [:]
        case .cidr(let range): (host, address) = (nil, "\(range.network)")
        default: return []
        }
        guard let app = connections.first(where: { isSame($0.app) })?.app else { return [] }
        return [TransportProtocol.tcp, .udp].filter(rule.condition.transport.matches).map { transport in
            var request = ConnectionRequest(app: app, host: host, ip: address, port: port, transport: transport)
            request.aliases = aliases
            return request
        }
    }

    func controlEdited(_ call: ControlCall, payload: String?, short: [Rule]?) throws -> (before: Rule, after: Rule) {
        let before = try controlFind(rules, call.arguments[0], "rule", name: \.name)
        var rule = before
        guard !BuiltInRules.isBuiltIn(ruleID: rule.id) else { throw ControlFailure(message: "A built-in rule cannot be edited.") }
        guard payload != nil || !call.options.isEmpty else { throw ControlFailure.usage("Nothing to change. Give an option or --file.") }
        if let payload {
            let replacement = short ?? []
            guard replacement.count == 1 else { throw ControlFailure.usage("--file for rules edit holds exactly one rule.") }
            var next = replacement[0]
            let names = try? RulePaste.read(payload).object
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
        try ReservedText.check(before, rule)
        return (before, rule)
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
            return "moved \(rule.id.uuidString) to \(ControlOutput.line(target.name))"
        }
        let anchor = try controlFind(rules, call.option("before") ?? "", "rule", name: \.name)
        guard anchor.id != rule.id else { throw ControlFailure.usage("A rule cannot go before itself.") }
        var place = section(anchor.id)
        checkSection: if isTopToBottom {
            var joined = rule
            joined.groupID = anchor.groupID
            let holder = ruleSeparators.holder(for: joined), target = ruleSeparators.holder(for: anchor)
            if let holder, holder.automatic != nil, holder.id != target?.id {
                throw ControlFailure(message: "The section \(ControlOutput.line(holder.name)) holds this rule; it can only be moved within it.")
            }
            if let target, target.automatic != nil, holder?.id != target.id {
                place = nil
                guard evaluationOrder?.first(where: { section($0) == target.id }) != anchor.id else { break checkSection }
                throw ControlFailure(message: "The section \(ControlOutput.line(target.name)) takes its rules by itself; this rule cannot be moved into it.")
            }
        }
        if anchor.groupID != rule.groupID { moveRule(rule.id, toGroup: anchor.groupID) }
        if isTopToBottom {
            moveInOrder([rule.id], before: anchor.id, separator: place)
            if let order = evaluationOrder, let at = order.firstIndex(of: rule.id), let before = order.firstIndex(of: anchor.id), at > before {
                return "\(rule.id.uuidString) is in \(ControlOutput.line(group(id: anchor.groupID)?.name ?? "")) but stays below \(anchor.id.uuidString): Keep at Bottom decides its place"
            }
        } else if let target = group(id: anchor.groupID) {
            var ordered = rules(in: target).filter { $0.id != rule.id }
            guard let at = ordered.firstIndex(where: { $0.id == anchor.id }), let moved = self.rule(id: rule.id) else { return "moved" }
            ordered.insert(moved, at: at)
            placeRules(ordered.map(\.id))
        }
        return "moved \(rule.id.uuidString) before \(anchor.id.uuidString)"
    }

    private func controlRuleImport(_ text: String) throws -> String {
        let summary: RulesImportSummary
        do { summary = try importRules(from: Data(text.utf8), mode: .merge) } catch { throw ControlFailure.usage(error.localizedDescription) }
        return "added \(summary.addedRules) rules and \(summary.addedGroups) groups, skipped \(summary.skippedRules)"
            + (summary.evaluationNote.map { "\n\(ControlOutput.line($0))" } ?? "")
    }
}

extension Rule {
    var conditionObject: Any {
        let data = (try? JSONEncoder().encode(condition)) ?? Data()
        return (try? JSONSerialization.jsonObject(with: data)) ?? [String: Any]()
    }

    var summaryForCommandLine: String { condition.summaryForCommandLine }
}
