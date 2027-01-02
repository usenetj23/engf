import Foundation
import ENGFCore

extension AppModel {
    func controlProtection(_ call: ControlCall) throws -> String {
        switch call.path[0] {
        case "status": return controlStatus(json: call.json)
        case "profile": return try controlProfiles(call)
        case "service": return try controlServices(call)
        case "detection": return try controlDetections(call)
        case "settings": return try controlSettingsGet(call)
        case "dns": return controlDNS(json: call.json)
        case "risky": return try controlRisky(call)
        default: return try controlModes(call)
        }
    }

    private func controlStatus(json: Bool) -> String {
        ControlOutput.record([
            ("filter", .text(status.text)), ("mode", .text(Self.controlModeWord(mode))), ("lockdown", .flag(lockdown)),
            ("paused", .flag(pause != nil)), ("profile", .text(isContentHidden ? "" : activeProfile?.name ?? "")),
            ("rules", .number(Int64(rules.count))), ("findings", .number(Int64(securityAlerts.count))),
            ("blocklists", .number(Int64(blocklists.count { $0.isEnabled }))), ("waiting", .number(Int64(pendingAlerts.count))),
            ("rulesInForce", .flag(filterRulesProblem == nil)), ("rulesProblem", .text(controlRulesProblem ?? "")),
        ], json: json)
    }

    var controlRulesProblem: String? { isContentHidden ? filterRulesNote : filterRulesProblem }

    func withRulesProblem(_ response: ControlResponse, json: Bool) -> ControlResponse {
        guard response.ok, !json, let problem = controlRulesProblem else { return response }
        var told = response
        told.output += (told.output.isEmpty ? "" : "\n") + "Not in force: \(ControlOutput.line(problem))"
        return told
    }

    static func controlModeWord(_ mode: OperatingMode) -> String { modeWords.first { $0.mode == mode }?.word ?? mode.rawValue }


    private func controlRisky(_ call: ControlCall) throws -> String {
        switch call.path[1] {
        case "show":
            return ControlOutput.record([
                ("waiting", .flag(revertWindow != nil)), ("change", .text(revertWindow.map { RiskyChange.titles($0.kinds) } ?? "")),
                ("secondsLeft", revertSecondsLeft(at: clock()).map { .number(Int64($0)) } ?? .none),
            ], json: call.json)
        case "keep":
            guard revertWindow != nil else { throw ControlFailure.notFound("No risky change is waiting to be kept.") }
            keepRiskyChange()
            return "kept"
        default:
            guard revertWindow != nil else { throw ControlFailure.notFound("No risky change is waiting to be kept.") }
            revertRiskyChange()
            return "put back"
        }
    }


    private func controlModes(_ call: ControlCall) throws -> String {
        switch call.path[0] {
        case "mode" where call.path[1] == "show":
            return ControlOutput.record([
                ("mode", .text(Self.controlModeWord(mode))), ("lockdown", .flag(lockdown)), ("paused", .flag(pause != nil)),
                ("pausedUntil", pause?.until.map { .text($0.formatted(.iso8601)) } ?? .none),
            ], json: call.json)
        case "mode":
            guard let new = Self.modeWords.first(where: { $0.word == call.arguments[0] })?.mode else {
                throw ControlFailure.usage("The mode is ask, allow or deny.")
            }
            setMode(new, by: .user)
            return "mode is \(call.arguments[0])"
        case "lockdown":
            guard let on = ControlValues.flag(call.arguments[0]) else { throw ControlFailure.usage("lockdown takes on or off.") }
            setLockdown(on, by: .user)
            if on, !lockdown { throw ControlFailure.usage(filterRulesProblem ?? "lockdown is not on") }
            return "lockdown is \(on ? "on" : "off")"
        case "pause":
            pauseProtection(for: TimeInterval(try controlPauseSeconds(call)), by: .user)
            return "paused for \(call.arguments[0])"
        default:
            resumeProtection()
            return "resumed"
        }
    }

    func controlPauseSeconds(_ call: ControlCall) throws -> Int {
        guard let seconds = ControlValues.seconds(call.arguments[0], maximum: 86_400), seconds >= 60, "mh".contains(call.arguments[0].last ?? " ") else {
            throw ControlFailure.usage("pause takes 1m to 24h, such as 30m or 2h.")
        }
        return seconds
    }


    private func controlProfiles(_ call: ControlCall) throws -> String {
        if call.path[1] == "list" {
            return ControlOutput.table(columns: ["name", "active", "mode", "onThisMac", "id"], rows: profiles.map { profile in
                [.text(profile.name), .flag(profile.id == activeProfileID), .text(Self.controlModeWord(profile.mode)),
                 .flag(isHere(profile.machineID)), .text(profile.id.uuidString)]
            }, json: call.json)
        }
        let profile = try controlFind(profiles, call.arguments[0], "profile", name: \.name)
        return ControlOutput.record([
            ("name", .text(profile.name)), ("id", .text(profile.id.uuidString)), ("active", .flag(profile.id == activeProfileID)),
            ("mode", .text(Self.controlModeWord(profile.mode))), ("incoming", .text(profile.incomingDefault.rawValue)),
            ("fallback", .flag(profile.isFallback)), ("autoSwitch", .flag(profile.autoSwitch)),
            ("wifiNetworks", .list(profile.wifiNetworks.map { .text($0) })), ("ethernet", .flag(profile.activatesOnEthernet)),
            ("schedule", profile.scheduleID.map { .text(scheduleName($0)) } ?? .none),
            ("dailyDataLimit", profile.dailyDataLimit.map { .number(Int64(clamping: $0)) } ?? .none),
            ("groups", .list(groups.filter { profile.enabledGroupIDs.contains($0.id) }.map { .text($0.name) })),
            ("blocklists", .list(blocklists.filter { profile.enabledBlocklistIDs.contains($0.id) }.map { .text($0.name) })),
        ], json: call.json)
    }

    private func controlServices(_ call: ControlCall) throws -> String {
        if call.path[1] == "list" {
            return ControlOutput.table(columns: ["id", "name", "category", "blocked", "exceptions"], rows: ServiceCatalog.all.map { service in
                [.text(service.id), .text(service.name), .text(service.category.rawValue), .flag(isServiceBlocked(service)),
                 .number(Int64(serviceExceptions(service)))]
            }, json: call.json)
        }
        let service = try controlService(call)
        let block = call.path[1] == "block"
        setService(service, blocked: block)
        return "\(ControlOutput.line(service.name)) is \(block ? "blocked" : "not blocked")"
    }

    func controlService(_ call: ControlCall) throws -> InternetService {
        let wanted = call.arguments[0].lowercased()
        guard let service = ServiceCatalog.all.first(where: { $0.id == wanted || $0.name.lowercased() == wanted }) else {
            throw ControlFailure.notFound("No service is called \(ControlOutput.line(call.arguments[0])). See service list.")
        }
        return service
    }

    private func controlDetections(_ call: ControlCall) throws -> String {
        if call.path[1] == "list" {
            return ControlOutput.table(columns: ["kind", "title", "enabled", "priority", "block", "notify", "webhook", "capture"],
                                       rows: SecurityAlertKind.allCases.map { kind in
                let policy = detectionPolicy(for: kind)
                return [.text(kind.rawValue), .text(kind.title), .flag(isDetectionEnabled(kind)), .text(policy.priority?.rawValue ?? "default"),
                        .text(policy.block.rawValue), .flag(policy.notify), .flag(policy.webhook), .flag(policy.capture)]
            }, json: call.json)
        }
        let (kind, policy, enabled) = try controlDetection(call)
        if policy != detectionPolicy(for: kind) { setDetectionPolicy(policy, for: kind) }
        if let enabled, enabled != isDetectionEnabled(kind) { setDetectionEnabled(kind, enabled) }
        return "changed \(kind.rawValue)"
    }

    func controlDetection(_ call: ControlCall) throws -> (kind: SecurityAlertKind, policy: DetectionPolicy, enabled: Bool?) {
        let wanted = call.arguments[0].lowercased()
        guard let kind = SecurityAlertKind.allCases.first(where: { $0.rawValue.lowercased() == wanted }) else {
            throw ControlFailure.notFound("No detection is called \(ControlOutput.line(call.arguments[0])). See detection list.")
        }
        guard !call.options.isEmpty else { throw ControlFailure.usage("Give at least one option.") }
        var policy = detectionPolicy(for: kind)
        let enabled = try controlFlag(call, "enabled")
        if let word = call.option("priority") {
            if word == "default" { policy.priority = nil } else {
                guard let priority = AlertSeverity(rawValue: word) else { throw ControlFailure.usage("--priority is info, warning, critical or default.") }
                policy.priority = priority
            }
        }
        if let word = call.option("block") {
            guard let block = DetectionPolicy.Block(rawValue: word) else { throw ControlFailure.usage("--block is none, day or forever.") }
            guard block == .none || kind.entityIsHost else { throw ControlFailure.usage("\(kind.title) is not about a host, so it cannot block one.") }
            policy.block = block
        }
        if let on = try controlFlag(call, "notify") { policy.notify = on }
        if let on = try controlFlag(call, "webhook") { policy.webhook = on }
        if let on = try controlFlag(call, "capture") {
            guard !on || kind.entityIsHost else { throw ControlFailure.usage("\(kind.title) is not about a host, so its flows cannot be captured.") }
            policy.capture = on
        }
        return (kind, policy, enabled)
    }


    private func controlSettingsGet(_ call: ControlCall) throws -> String {
        let extra: [(String, ControlValue, Bool, String)] = [
            ("mode", .text(Self.controlModeWord(mode)), true, "ask, allow or deny"), ("lockdown", .flag(lockdown), true, "on or off"),
        ]
        let rows = extra.map { [ControlValue.text($0.0), $0.1, .flag($0.2), .text($0.3)] }
            + ControlSetting.all.map { [.text($0.name), $0.value(in: settings), .flag($0.isWritable), .text($0.rangeText)] }
        guard let key = call.arguments.first else {
            return ControlOutput.table(columns: ["name", "value", "writable", "allowed"], rows: rows, json: call.json)
        }
        guard let row = rows.first(where: { $0[0] == .text(key) }) else {
            throw ControlFailure.notFound("No setting is called \(ControlOutput.line(key)).")
        }
        return ControlOutput.record(zip(["name", "value", "writable", "allowed"], row).map { ($0, $1) }, json: call.json)
    }

    func controlChanged(_ key: String, to value: String) throws -> (setting: ControlSetting, updated: AppSettings) {
        guard let setting = ControlSetting.named(key) else { throw ControlFailure.notFound("No setting is called \(ControlOutput.line(key)). See: engfctl settings get") }
        do { return (setting, try setting.applying(value, to: settings).get()) } catch { throw ControlFailure.usage(error.message) }
    }

    func controlSetAllowed(_ key: String, to value: String) -> ControlResponse {
        do {
            let updated = try controlChanged(key, to: value).updated
            updateSettings(by: .user) { $0 = updated }
        } catch { return Self.controlReply(error as? ControlFailure ?? ControlFailure(message: error.localizedDescription)) }
        auditControl("setting", "\(key) \(value)")
        return ControlResponse(ok: true, output: "\(ControlOutput.line(key)) is \(ControlOutput.line(value))")
    }

    private func controlDNS(json: Bool) -> String {
        ControlOutput.record([
            ("enabled", .flag(settings.dnsProtectionEnabled)), ("upstream", .text(ControlMask.url(settings.dnsUpstreamURL))),
            ("appResolvers", .number(Int64(settings.dnsAppResolvers.count))),
            ("blockedSuffixes", .list(settings.dnsBlockedSuffixes.map { .text($0) })),
            ("blockedTypes", .list(settings.dnsBlockedTypes.map { .number(Int64($0)) })),
            ("overrides", .number(Int64(settings.dnsOverrides.count))), ("sinkhole", .text(settings.dnsSinkholeAddress)),
            ("sinkholeBlocklists", .flag(settings.dnsSinkholeBlocklists)),
        ], json: json)
    }


    func controlBlocklists(_ call: ControlCall) async throws -> String {
        switch call.path[1] {
        case "list":
            return ControlOutput.table(columns: ["name", "enabled", "source", "entries", "updated", "checked", "error", "id"], rows: blocklists.map { list in
                [.text(list.name), .flag(list.isEnabled), .text(list.isBuiltIn ? "built-in" : list.remoteURL != nil ? "subscribed" : "imported"),
                 .number(Int64(list.entries.count)), Self.controlDate(list.updatedAt), Self.controlDate(list.checkedAt),
                 list.updateProblem.map { .text($0) } ?? .none, .text(list.id.uuidString)]
            }, json: call.json)
        case "on", "off":
            let list = try controlFind(blocklists, call.arguments[0], "blocklist", name: \.name)
            let on = call.path[1] == "on"
            setBlocklistStatus(list.id, on ? .on : .off, by: .app)
            return "\(ControlOutput.line(list.name)) is \(call.path[1])"
        default:
            var subscribed = blocklists.filter { $0.remoteURL != nil }
            if let name = call.arguments.first { subscribed = [try controlFind(subscribed, name, "subscribed blocklist", name: \.name)] }
            guard !isControlUpdating else {
                throw ControlFailure(message: "An update is already running. engfctl blocklist list shows when each list was checked.", exit: ControlExit.tryLater)
            }
            isControlUpdating = true
            defer { isControlUpdating = false }
            for list in subscribed { await refreshBlocklist(list.id) }
            let lines = subscribed.compactMap { old in
                blocklists.first { $0.id == old.id }.map { "\(ControlOutput.line($0.name)): \($0.updateProblem.map(ControlOutput.line) ?? "\($0.entries.count) entries")" }
            }
            return lines.isEmpty ? "no subscribed lists" : lines.joined(separator: "\n")
        }
    }
}
