import Foundation
import ENGFCore

extension AppModel {
    func controlLoosening(_ request: ControlRequest, short: [Rule]?) throws -> ControlQuestion? {
        let target = request.target ?? ""
        switch request.command {
        case .status, .rulesList, .rulesExport, .alertsList, .verifyAudit, .profilesList, .groupsList, .log, .backup, .settingsList: return nil
        case .block: return nil
        case .captureApplication, .captureAddress, .captureStop: return nil
        case .restore: return nil
        case .profileUse:
            return (try? controlProfile(target)).flatMap(profileQuestion)
        case .groupOn, .groupOff:
            return (try? controlGroup(target)).flatMap { groupQuestion($0, on: request.command == .groupOn) }
        case .settingsSet: return try settingQuestion(target, to: request.value ?? "")
        case .mcp: throw Self.cannotShow()
        case .operation:
            guard let call = request.call else { throw Self.cannotShow() }
            return try operationQuestion(call, payload: request.payload, short: short)
        }
    }

    private func operationQuestion(_ call: ControlCall, payload: String?, short: [Rule]?) throws -> ControlQuestion? {
        guard let spec = ControlCatalog.spec(exactly: call.path) else { throw Self.cannotShow() }
        guard spec.mayLoosen else { return nil }
        switch call.path[0] {
        case "rules": return try ruleQuestion(call, payload: payload, short: short)
        case "group", "tag", "appgroup", "hostgroup", "portgroup", "schedule": return try objectQuestion(call)
        case "mode":
            return Self.modeWords.first { $0.word == call.arguments[0] }.flatMap { modeQuestion($0.mode) }
        case "lockdown": return call.arguments == ["off"] ? lockdownQuestion() : nil
        case "pause":
            let seconds = try controlPauseSeconds(call)
            return ControlQuestion(change: tr("Pause protection: every connection is let through."), details: [tr("Duration: \(Self.length(seconds))")])
        case "risky":
            guard call.path[1] == "revert", let window = revertWindow else { return nil }
            return ControlQuestion(change: tr("Undo the last risky change."), details: [RiskyChange.titles(window.kinds)])
        case "service":
            let service = try controlService(call)
            let ids = ServiceCatalog.ruleIDs(for: service)
            let own = rules.filter { ids.contains($0.id) || (call.path[1] == "block" && $0.groupID == ServiceCatalog.groupID) }
            guard call.path[1] == "block" ? !own.allSatisfy(RuleTightening.onlyBlocks) : !own.isEmpty else { return nil }
            return ControlQuestion(change: call.path[1] == "block" ? tr("Turn on rules that do not only block.") : tr("Stop blocking a service."),
                                   details: [tr("Name: \(service.name)")] + controlRuleLines(own))
        case "blocklist": return try blocklistQuestion(call)
        case "detection": return try detectionQuestion(call)
        case "alerts":
            let (alert, decision) = try controlDecision(call)
            guard decision.action != .deny else { return nil }
            return answerQuestion(alert, decision)
        default: throw Self.cannotShow()
        }
    }

    static func cannotShow() -> ControlFailure {
        ControlFailure(message: "eNGF cannot show what this command would change, so engfctl may not run it. Use the eNGF window.", exit: ControlExit.refused)
    }


    private func ruleQuestion(_ call: ControlCall, payload: String?, short: [Rule]?) throws -> ControlQuestion? {
        switch call.path[1] {
        case "add":
            guard let short else { throw Self.cannotShow() }
            let loosening = short.filter { !RuleTightening.onlyBlocks($0) }
            guard !loosening.isEmpty else { return nil }
            return ControlQuestion(change: tr("Add rules that do not only block: \(loosening.count)"), details: controlRuleLines(loosening))
        case "import":
            let archive: RulesArchive
            do { archive = try RulesArchive.decode(Data((payload ?? "").utf8)) } catch { throw ControlFailure.usage(error.localizedDescription) }
            let known = Set(rules.map(\.id))
            let new = archive.rules.filter { !known.contains($0.id) }
            let loosening = new.filter { !RuleTightening.onlyBlocks($0) }
            return ControlQuestion(change: tr("Import rules from a file: \(new.count)"), details:
                controlRuleLines(loosening, in: controlObjects.adding(archive)) + [tr("Rules that only block: \(new.count - loosening.count)")]
                + newObjects(in: archive))
        case "edit":
            let (before, after) = try controlEdited(call, payload: payload, short: short)
            let moves = isTopToBottom && ruleSeparators.holder(for: before)?.id != ruleSeparators.holder(for: after)?.id
            guard moves || RuleTightening.mayLoosen(before, to: after) || (Scanners.isOnlyListed(before) && !after.isEnabled) else { return nil }
            return ControlQuestion(change: tr("Change a rule."), details: [tr("Now:")] + controlRuleLines([before])
                                   + [tr("Then:")] + controlRuleLines([after]))
        case "enable":
            let rule = try controlFind(rules, call.arguments[0], "rule", name: \.name)
            guard !rule.isEnabled, !RuleTightening.onlyBlocks(rule) else { return nil }
            return ControlQuestion(change: tr("Turn on a rule."), details: controlRuleLines([rule]))
        case "disable":
            let rule = try controlFind(rules, call.arguments[0], "rule", name: \.name)
            return rule.isEnabled || Scanners.isOnlyListed(rule) ? ControlQuestion(change: tr("Turn off a rule."), details: controlRuleLines([rule])) : nil
        case "delete":
            let rule = try controlFind(rules, call.arguments[0], "rule", name: \.name)
            return BuiltInRules.isBuiltIn(ruleID: rule.id) ? nil : ControlQuestion(change: tr("Delete a rule."), details: controlRuleLines([rule]))
        case "move":
            let rule = try controlFind(rules, call.arguments[0], "rule", name: \.name)
            guard !BuiltInRules.isBuiltIn(ruleID: rule.id), (call.option("group") == nil) != (call.option("before") == nil) else { return nil }
            var place: [String] = []
            if let name = call.option("group") { place = [tr("Then:"), tr("Group: \(Self.controlQuoted(try controlFind(groups, name, "rule group", name: \.name).title))")] }
            if let name = call.option("before") {
                let anchor = try controlFind(rules, name, "rule", name: \.name)
                if anchor.id == rule.id || (!isTopToBottom && anchor.groupID == rule.groupID) { return nil }
                place = [tr("Placed before this rule:")] + controlRuleLines([anchor])
            }
            return ControlQuestion(change: tr("Move a rule, which can change what decides."), details: controlRuleLines([rule]) + place)
        default: throw Self.cannotShow()
        }
    }

    private func newObjects(in archive: RulesArchive) -> [String] {
        let apps = archive.appGroups.filter { group in !appGroups.contains { $0.id == group.id } }
        let hosts = (archive.hostGroups ?? []).filter { group in !hostGroups.contains { $0.id == group.id } }
        let ports = (archive.portGroups ?? []).filter { group in !portGroups.contains { $0.id == group.id } }
        return apps.flatMap { group in
            [Self.controlMembers(group)] + (group.tags.isEmpty ? [] : ["\(tr("Tags")): \(group.tags.joined(separator: ", "))"])
                + controlRuleLines(controlRules(naming: group).filter { !RuleTightening.onlyBlocks($0) }, isNamed: false)
        } + hosts.map(Self.controlContents) + ports.map(Self.controlContents)
    }

    private func answerQuestion(_ alert: PendingAlert, _ decision: AlertDecision) -> ControlQuestion {
        let made = ruleAnswering(alert, decision, now: clock())
        let connection = (made == nil ? [Self.controlProgram(alert.app.ref())] : []) + ["\(alert.endpoint.displayHost):\(alert.endpoint.servicePort(alert.direction))"]
        let moved = changedProgramRules(for: alert.app).filter { !RuleTightening.onlyBlocks($0) }
        return ControlQuestion(change: tr("Allow a connection that is waiting for your answer."), details:
            (made.map { controlRuleLines([$0], isNamed: false, lifetimePhrase: RuleSentence.duration(decision.remember)) } ?? [tr("Only this connection")])
            + connection + (alert.suspicion.map { [shown($0.text)] } ?? [])
            + (moved.isEmpty ? [] : [tr("These rules for another version of the program accept this one from now on:")] + controlRuleLines(moved)))
    }

    private static func length(_ seconds: Int) -> String {
        Duration.seconds(seconds).formatted(.units(allowed: [.hours, .minutes], width: .wide).locale(Localization.locale))
    }


    private func groupQuestion(_ group: RuleGroup, on: Bool) -> ControlQuestion? {
        guard group.isEnabled != on else { return nil }
        let held = rules.filter { $0.groupID == group.id && $0.isEnabled }
        let opening = held.filter { !RuleTightening.onlyBlocks($0) }
        guard !on || !opening.isEmpty else { return nil }
        return ControlQuestion(change: on ? tr("Turn on a rule group that does not only block.") : tr("Turn off a rule group."),
                               details: [Self.nameLine(group.name)] + (on ? controlRuleLines(opening) : controlLostLines(held)))
    }

    private func objectQuestion(_ call: ControlCall) throws -> ControlQuestion? {
        let name = call.arguments[0]
        let deletes = call.path[1] == "delete"
        switch call.path[0] {
        case "group":
            let group = try controlFind(groups, name, "rule group", name: \.name)
            guard !BuiltInRules.isBuiltIn(groupID: group.id), groups.count > 1 else { return nil }
            return ControlQuestion(change: tr("Delete a rule group with its rules."),
                                   details: [Self.nameLine(group.name)] + controlLostLines(rules.filter { $0.groupID == group.id }))
        case "tag":
            let group = try controlFind(appGroups, name, "application group", name: \.name)
            let tags = AppGroup.normalizedTags(try call.option("tags").map(Self.controlList) ?? group.tags)
            let category = call.option("category") ?? group.category
            guard tags != group.tags || category != group.category else { return nil }
            return ControlQuestion(change: tr("Change an object that rules can name."),
                                   details: [Self.nameLine(group.name)]
                                   + difference(group.tags + [group.category], tags + [category]) + [Self.controlMembers(group)]
                                   + controlRuleLines(rules.filter { if case .tag(let tag) = $0.condition.app { Set(tags).symmetricDifference(group.tags).contains(tag) } else { false } }))
        case "appgroup":
            let group = try controlFind(appGroups, name, "application group", name: \.name)
            var change: [String] = []
            switch call.path[1] {
            case "add-app":
                let app = try controlApp(call.arguments[1])
                if !group.contains(app) { change = [tr("Added: \(Self.controlProgram(app.ref()))")] }
            case "remove-app":
                let wanted = call.arguments[1].lowercased()
                change = group.members.filter { $0.name.lowercased() == wanted || $0.bundleID?.lowercased() == wanted }.map { tr("Removed: \(Self.controlProgram($0))") }
            default: break
            }
            return changeOfObject(group.name, deletes: deletes, usedBy: rules(targeting: group), affecting: controlRules(naming: group),
                                  holding: Self.controlMembers(group), change)
        case "hostgroup":
            let group = try controlFind(hostGroups, name, "host group", name: \.name)
            var next = group
            if let entries = call.option("entries") { next.entries = try Self.controlList(entries) }
            if let ports = call.option("ports") { next.ports = try Self.controlList(ports) }
            if !deletes {
                guard group.kind == .application || call.option("ports") == nil else { return nil }
                try controlCheck(next)
            }
            return changeOfObject(group.name, deletes: deletes, usedBy: rules(targetingHostGroup: group.id), holding: Self.controlContents(group),
                                  difference(group.entries, next.entries) + difference(group.ports, next.ports))
        case "portgroup":
            let group = try controlFind(portGroups, name, "port group", name: \.name)
            return changeOfObject(group.name, deletes: deletes, usedBy: rules(targetingPortGroup: group.id), holding: Self.controlContents(group),
                                  difference(group.entries, try call.option("entries").map(controlPorts) ?? group.entries))
        case "schedule":
            let schedule = try controlFind(schedules, name, "schedule", name: \.name)
            if deletes, !scheduleUses(schedule.id).isEmpty { return nil }
            let parts = try controlScheduleParts(call)
            guard deletes || parts.days ?? schedule.weekdays != schedule.weekdays || parts.windows ?? schedule.windows != schedule.windows else { return nil }
            var next = schedule
            next.weekdays = parts.days ?? schedule.weekdays
            next.windows = parts.windows ?? schedule.windows
            let id = schedule.id
            let affected = rules.filter { rule in
                rule.scheduleID == id || ruleSeparators.holder(for: rule)?.scheduleID == id
                    || appGroups.contains { $0.scheduleID == id && rule.condition.app == .group($0.id) }
            }
            return ControlQuestion(change: deletes ? tr("Delete an object.") : tr("Change an object that rules can name."), details:
                [Self.nameLine(schedule.name)] + (deletes ? [schedule.summary()] : values(schedule.summary(), next.summary()))
                + profiles.filter { $0.scheduleID == id }.map { "\(tr("Profile")): \(Self.controlQuoted($0.name))" } + controlRuleLines(affected))
        default: throw Self.cannotShow()
        }
    }

    private func changeOfObject(_ name: String, deletes: Bool, usedBy used: [Rule], affecting: [Rule]? = nil, holding: String,
                                _ difference: [String]) -> ControlQuestion? {
        let affected = controlRuleLines(affecting ?? used)
        if deletes { return used.isEmpty ? ControlQuestion(change: tr("Delete an object."), details: [holding] + affected) : nil }
        guard !difference.isEmpty else { return nil }
        return ControlQuestion(change: tr("Change an object that rules can name."), details: [Self.nameLine(name)] + difference + affected)
    }

    func difference(_ old: [String], _ new: [String]) -> [String] {
        let before = Set(old), after = Set(new)
        return new.filter { !before.contains($0) && !$0.isEmpty }.map { tr("Added: \($0)") }
            + old.filter { !after.contains($0) && !$0.isEmpty }.map { tr("Removed: \($0)") }
    }


    private func profileQuestion(_ next: Profile) -> ControlQuestion? {
        guard next.id != activeProfileID || (next.mode != mode && !ManagementPolicy.stricter(next.mode, than: mode)) else { return nil }
        return ControlQuestion(change: tr("Switch to another profile."), details: [Self.nameLine(next.name)]
                               + profileLines(from: activeProfile, to: next))
    }

    private func profileLines(from current: Profile?, to next: Profile) -> [String] {
        let isOff = { (id: UUID, now: Set<UUID>?, then: Set<UUID>) in now?.contains(id) ?? true && !then.contains(id) }
        let isOn = { (id: UUID, now: Set<UUID>?, then: Set<UUID>) in now.map { !$0.contains(id) } ?? false && then.contains(id) }
        let live = groups.filter(\.isEnabled)
        let off = live.filter { isOff($0.id, current?.enabledGroupIDs, next.enabledGroupIDs) }
        let on = live.filter { isOn($0.id, current?.enabledGroupIDs, next.enabledGroupIDs) }
        let lists = blocklists.filter { $0.status != .off && isOff($0.id, current?.enabledBlocklistIDs, next.enabledBlocklistIDs) }
        func held(_ group: RuleGroup) -> [Rule] { rules.filter { $0.groupID == group.id && $0.isEnabled } }
        return values(mode.title, next.mode.title) + otherProfileValues(current, next)
            + on.flatMap { [tr("Turned on: \(Self.controlQuoted($0.name))")] + controlRuleLines(held($0).filter { !RuleTightening.onlyBlocks($0) }, isNamed: false) }
            + off.flatMap { [tr("Turned off: \(Self.controlQuoted($0.name))")] + controlLostLines(held($0)) }
            + lists.map { "\(tr("Turned off: \(Self.controlQuoted($0.name))")), \(tr("\($0.entries.count) entries"))" }
    }

    func otherProfileValues(_ now: Profile?, _ next: Profile) -> [String] {
        func trust(_ value: Bool?) -> String { value.map { $0 ? tr("on") : tr("off") } ?? tr("Default") }
        func changed(_ label: String, _ old: String?, _ new: String) -> [String] {
            old == new ? [] : ["\(label): \((old.map { values($0, new) } ?? [new]).joined(separator: ", "))"]
        }
        return changed(tr("Incoming without a rule"), now?.incomingDefault.title, next.incomingDefault.title)
            + changed(tr("Incoming from the local network"), now.map { trust($0.trustsLocalNetwork) }, trust(next.trustsLocalNetwork))
            + changed(tr("Resolvers"), now.map { ($0.dnsDomainResolvers ?? []).joined(separator: ", ") }, (next.dnsDomainResolvers ?? []).joined(separator: ", "))
    }

    static func nameLine(_ name: String) -> String { tr("Name: \(controlQuoted(name))") }

    func values(_ now: String, _ then: String) -> [String] { ["\(tr("Now:")) \(now)", "\(tr("Then:")) \(then)"] }

    private func modeQuestion(_ next: OperatingMode) -> ControlQuestion? {
        guard next != mode, !ManagementPolicy.stricter(next, than: mode) else { return nil }
        return ControlQuestion(change: tr("Set a less strict mode."), details: values(mode.title, next.title))
    }

    private func lockdownQuestion() -> ControlQuestion? {
        lockdown ? ControlQuestion(change: tr("Turn off Lockdown."), details: []) : nil
    }

    private func blocklistQuestion(_ call: ControlCall) throws -> ControlQuestion? {
        switch call.path[1] {
        case "off":
            let list = try controlFind(blocklists, call.arguments[0], "blocklist", name: \.name)
            guard list.status != .off else { return nil }
            return ControlQuestion(change: tr("Turn off a blocklist."), details:
                [Self.nameLine(list.name), tr("\(list.entries.count) entries")] + (list.remoteURL.map { [$0.absoluteString] } ?? []))
        default:
            guard !settings.autoUpdateBlocklists, !settings.reviewBlocklistUpdates else { return nil }
            let subscribed = blocklists.filter { $0.remoteURL != nil }
            let named = try call.arguments.first.map { [try controlFind(subscribed, $0, "subscribed blocklist", name: \.name)] } ?? subscribed
            return named.isEmpty ? nil : ControlQuestion(change: tr("Update blocklists, though automatic updates are off."), details: named.map { Self.nameLine($0.name) })
        }
    }

    private func detectionQuestion(_ call: ControlCall) throws -> ControlQuestion? {
        let (kind, policy, enabled) = try controlDetection(call)
        let old = detectionPolicy(for: kind)
        let isOn = isDetectionEnabled(kind)
        guard old.givesUp(policy) || (enabled == false && isOn) else { return nil }
        func lines(_ policy: DetectionPolicy, isOn: Bool) -> [String] {
            let flag = { (on: Bool) in on ? tr("on") : tr("off") }
            return [(tr("Enabled"), flag(isOn)), (tr("Severity"), policy.priority?.title ?? tr("Default")), (tr("Block"), DetectionsScreen.title(of: policy.block)),
                    (tr("Notify"), flag(policy.notify)), (tr("Webhook"), flag(policy.webhook)), (tr("Capture"), flag(policy.capture))].map { "\($0): \($1)" }
        }
        return ControlQuestion(change: tr("Weaken a detection."), details: [tr("Name: \(kind.title)"), tr("Now:")] + lines(old, isOn: isOn)
                               + [tr("Then:")] + lines(policy, isOn: enabled ?? isOn))
    }

    private func settingQuestion(_ key: String, to value: String) throws -> ControlQuestion? {
        if key == "mode" { return Self.modeWords.first { $0.word == value }.flatMap { modeQuestion($0.mode) } }
        if key == "lockdown" { return value == "off" ? lockdownQuestion() : nil }
        let (setting, updated) = try controlChanged(key, to: value)
        guard setting.loosens(from: settings, to: updated) else { return nil }
        func text(_ settings: AppSettings) -> String {
            switch setting.value(in: settings) {
            case .flag(let on): on ? tr("on") : tr("off")
            case .number(let number): String(number)
            default: ""
            }
        }
        return ControlQuestion(change: tr("Change a setting."), details: [tr("Name: \(setting.name)")] + values(text(settings), text(updated)))
    }
}
