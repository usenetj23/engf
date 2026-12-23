import Foundation
import ENGFCore

extension AppModel {
    public func syncControlServer() {
        guard let path = controlSocketPath else { return }
        guard settings.commandLineEnabled else {
            controlServer?.stop()
            controlServer = nil
            return
        }
        guard controlServer == nil else { return }
        do {
            controlServer = try ControlServer(path: path) { [weak self] request, reply in
                Task { @MainActor in
                    reply(await self?.handleControl(request) ?? ControlResponse(ok: false, output: "eNGF is quitting"))
                }
            }
        } catch {
            fail("Command line access did not start", error.localizedDescription)
        }
    }

    func handleControl(_ request: ControlRequest) async -> ControlResponse {
        if request.command == .operation { return await controlOperate(request) }
        switch request.command {
        case .profileUse, .groupOn, .groupOff, .log, .backup, .settingsSet, .captureApplication, .captureAddress, .captureStop, .restore:
            guard settings.commandLineMayChange else {
                return ControlResponse(ok: false, output: "Turn on “engfctl may change protection and read history” in eNGF Settings, Privacy & Data", exit: ControlExit.refused)
            }
        case .status, .rulesList, .rulesExport, .alertsList, .verifyAudit, .block, .profilesList, .groupsList, .settingsList, .operation: break
        }
        if isContentHidden, [.rulesList, .rulesExport, .alertsList, .profilesList, .groupsList, .log, .backup, .captureApplication, .captureAddress].contains(request.command) {
            return ControlResponse(ok: false, output: "eNGF is locked", exit: ControlExit.refused)
        }
        if isSettingsLocked, [.settingsSet, .captureApplication, .captureAddress, .captureStop, .restore].contains(request.command) {
            return ControlResponse(ok: false, output: "eNGF settings are locked", exit: ControlExit.refused)
        }
        switch request.command {
        case .operation:
            return ControlResponse(ok: false, output: "Not a command")
        case .settingsList:
            return ControlResponse(ok: true, output: controlSettings)
        case .settingsSet:
            return controlSet(request.target ?? "", to: request.value ?? "")
        case .captureApplication, .captureAddress:
            return await controlCapture(request.target ?? "", isApplication: request.command == .captureApplication,
                                  seconds: request.ttl ?? LiveCapture.durationSeconds)
        case .captureStop:
            captures.stop()
            return ControlResponse(ok: true, output: "")
        case .restore:
            return controlRestore(request.target ?? "")
        case .profilesList:
            let lines = profiles.map { "\($0.id == activeProfileID ? "*" : " ") \($0.name)" }
            return ControlResponse(ok: true, output: lines.joined(separator: "\n"))
        case .groupsList:
            let lines = groups.map { "\($0.isEnabled ? "on " : "off")\t\($0.name)" }
            return ControlResponse(ok: true, output: lines.joined(separator: "\n"))
        case .profileUse:
            guard !isSettingsLocked else { return ControlResponse(ok: false, output: "eNGF settings are locked", exit: ControlExit.refused) }
            let found = profiles.filter { $0.name == request.target && isHere($0.machineID) }
            guard found.count == 1 else { return ControlResponse(ok: false, output: "No single profile of this Mac has that name") }
            switchProfile(found[0].id)
            auditLog?.append("command line profile", found[0].name)
            return ControlResponse(ok: true, output: "switched to \(found[0].name)")
        case .groupOn, .groupOff:
            guard !isSettingsLocked else { return ControlResponse(ok: false, output: "eNGF settings are locked", exit: ControlExit.refused) }
            let found = groups.filter { $0.name == request.target }
            guard found.count == 1 else { return ControlResponse(ok: false, output: "No single rule group has that name") }
            let on = request.command == .groupOn
            setGroupEnabled(found[0].id, on)
            auditLog?.append("command line rule group", "\(found[0].name) \(on ? "on" : "off")")
            return ControlResponse(ok: true, output: "\(found[0].name) is \(on ? "on" : "off")")
        case .log:
            let limit = min(max(request.count ?? ControlRequest.defaultLogEntries, 1), ControlRequest.maximumLogEntries)
            do {
                if let after = request.after {
                    let next = try await LogStream.poll(store: store, after: after)
                    return ControlResponse(ok: true, output: next.csv, cursor: next.cursor)
                }
                await flushPersistence()
                let entries = try await store.logEntries(LogQuery(), since: .distantPast, limit: limit)
                return ControlResponse(ok: true, output: LogEntry.csv(entries), cursor: entries.map(\.id).max() ?? 0)
            } catch {
                return ControlResponse(ok: false, output: error.localizedDescription)
            }
        case .backup:
            do {
                return ControlResponse(ok: true, output: String(decoding: try await backupData(), as: UTF8.self))
            } catch {
                return ControlResponse(ok: false, output: error.localizedDescription)
            }
        case .status:
            return ControlResponse(ok: true, output: [
                "filter: \(status.text)", "paused: \(pause.map { $0.until.map { "until \($0.formatted(.iso8601))" } ?? "yes" } ?? "no")",
                "mode: \(mode.title)", "lockdown: \(lockdown ? "on" : "off")",
                "rules: \(rules.count)", "findings: \(securityAlerts.count)",
            ].joined(separator: "\n"))
        case .rulesList:
            let lines = rules.map { rule in
                "\(rule.id.uuidString)\t\(rule.action.rawValue)\t\(rule.isEnabled ? "enabled" : "disabled")\t\(rule.condition.summaryForCommandLine)"
            }
            return ControlResponse(ok: true, output: lines.joined(separator: "\n"))
        case .rulesExport:
            guard let data = try? exportRulesJSON() else { return ControlResponse(ok: false, output: "The rules could not be encoded") }
            return ControlResponse(ok: true, output: String(decoding: data, as: UTF8.self))
        case .alertsList:
            return ControlResponse(ok: true, output: String(decoding: AlertExport.data(securityAlerts, as: .csv, state: reviewLabel(of:)),
                                                                as: UTF8.self))
        case .verifyAudit:
            switch auditLog?.verify() {
            case .intact(let entries): return ControlResponse(ok: true, output: "intact, \(entries) entries")
            case .broken(let entry): return ControlResponse(ok: false, output: "changed at entry \(entry)")
            case nil: return ControlResponse(ok: false, output: "There is no audit log")
            }
        case .block:
            guard let target = request.target, ControlRequest.isBlockable(target),
                  let ttl = request.ttl, ttl > 0, ttl <= ControlRequest.maximumTTL else {
                return ControlResponse(ok: false, output: "block needs a host or address and a time of at most 30 days")
            }
            let until = clock().addingTimeInterval(TimeInterval(ttl))
            guard let rule = blockHost(target, lifetime: .until(until), unapproved: true) else {
                return ControlResponse(ok: false, output: "The rule was not added")
            }
            auditLog?.append("command line block", "\(target) for \(ttl) s")
            guard isDecidingBlock(rule) else {
                return ControlResponse(ok: false, output: "\(target) already has a Deny rule, \(rule.id.uuidString), but its section is off or an Allow above it may let connections through. Move it up in Rules.")
            }
            let end = if case .until(let end) = rule.lifetime { "until \(end.formatted(.iso8601))" } else { "by a rule that was there already" }
            return ControlResponse(ok: true, output: "blocked \(target) \(end)")
        }
    }

    public var managementPolicy: ManagementPolicy {
        ManagementPolicy(blocklistURLs: blocklists.filter { ruleSubscription(ofList: $0.id) == nil }.compactMap { $0.remoteURL?.absoluteString }.filter { $0.hasPrefix("https://") },
                         defaultMode: mode, lockdownOnCritical: settings.autoLockdownOnCritical,
                         dnsBlockedSuffixes: settings.dnsBlockedSuffixes)
    }

    @discardableResult
    public func applyPolicy(_ policy: ManagementPolicy) async -> [String] {
        guard permitsChange(by: .user, raisesProtection: true) else { return [] }
        var report: [String] = []
        if let wanted = policy.defaultMode {
            if ManagementPolicy.stricter(wanted, than: mode) {
                setMode(wanted)
                report.append("Set the mode to \(wanted.title)")
            } else if wanted != mode {
                report.append("Kept the stricter mode \(mode.title)")
            }
        }
        if policy.lockdownOnCritical, !settings.autoLockdownOnCritical {
            updateSettings { $0.autoLockdownOnCritical = true }
            report.append("Turned on lockdown for critical findings")
        }
        let names = policy.dnsBlockedSuffixes.filter { !settings.dnsBlockedSuffixes.contains($0) }
        if !names.isEmpty {
            updateSettings { $0.dnsBlockedSuffixes += names }
            report.append("Added \(names.count) blocked DNS names")
        }
        for text in policy.blocklistURLs {
            guard let url = URL(string: text), !blocklists.contains(where: { $0.remoteURL == url }) else { continue }
            do {
                try await subscribeToBlocklist(url: url)
                report.append("Subscribed to \(text)")
            } catch {
                report.append("Could not subscribe to \(text): \(error.localizedDescription)")
            }
        }
        auditLog?.append("profile applied", report.joined(separator: "; "))
        return report
    }
}

extension RuleCondition {
    var summaryForCommandLine: String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return String(decoding: (try? encoder.encode(self)) ?? Data(), as: UTF8.self)
    }
}
