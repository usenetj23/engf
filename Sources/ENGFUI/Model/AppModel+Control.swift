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
        if askControlQuestion == nil { askControlQuestion = ControlQuestionAlert.ask }
        do {
            controlServer = try ControlServer(path: path) { [weak self] request, caller, reply in
                Task { @MainActor in
                    reply(await self?.handleControl(request, from: caller) ?? ControlResponse(ok: false, output: "eNGF is quitting"))
                }
            }
        } catch {
            fail(tr("Command line access did not start"), error.localizedDescription)
        }
    }

    func handleControl(_ request: ControlRequest, from caller: ControlCaller? = nil) async -> ControlResponse {
        await Localization.$taskLanguage.withValue("en") { await answerControl(request, from: caller) }
    }

    private func answerControl(_ request: ControlRequest, from caller: ControlCaller?) async -> ControlResponse {
        if request.command == .operation { return await controlOperate(request, from: caller) }
        if request.command == .mcp { return await controlMCP(request, from: caller) }
        if let refusal = controlRefusal(of: request) { return refusal }
        do {
            let refusal = try await controlApproval(of: request, short: nil, from: caller) { controlRefusal(of: request) }
            if let refusal { return refusal }
        } catch {
            return Self.controlReply(error)
        }
        let response = await runControl(request, from: caller)
        return [.block, .groupOn, .groupOff, .profileUse, .restore, .settingsSet].contains(request.command) ? withRulesProblem(response, json: false) : response
    }

    func controlRefusal(of request: ControlRequest, by origin: ControlOrigin = .commandLine) -> ControlResponse? {
        ControlGate(mayChange: settings.commandLineMayChange, mayAsk: settings.aiAppsMayAsk, isLocked: isSettingsLocked, isHidden: isContentHidden)
            .refusal(of: request, by: origin == .aiApp ? .aiApp : .commandLine)
            .map { Self.controlReply(ControlFailure(message: $0.message, exit: $0.exit)) }
    }

    func runControl(_ request: ControlRequest, from caller: ControlCaller?, by origin: ControlOrigin = .commandLine) async -> ControlResponse {
        switch request.command {
        case .operation, .mcp:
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
            return controlRestore(request.target ?? "", from: caller)
        case .profilesList:
            let lines = profiles.map { "\($0.id == activeProfileID ? "*" : " ") \(ControlOutput.line($0.name))\t\($0.id.uuidString)" }
            return ControlResponse(ok: true, output: lines.joined(separator: "\n"))
        case .groupsList:
            let lines = groups.map { "\($0.isEnabled ? "on " : "off")\t\(ControlOutput.line($0.name))\t\($0.id.uuidString)" }
            return ControlResponse(ok: true, output: lines.joined(separator: "\n"))
        case .profileUse:
            let found: Profile
            do { found = try controlProfile(request.target ?? "") } catch { return Self.controlReply(error) }
            switchProfile(found.id)
            auditControl("profile", found.name)
            return ControlResponse(ok: true, output: "switched to \(ControlOutput.line(found.name))")
        case .groupOn, .groupOff:
            let found: RuleGroup
            do { found = try controlGroup(request.target ?? "") } catch { return Self.controlReply(error) }
            let on = request.command == .groupOn
            setGroupEnabled(found.id, on)
            auditControl("rule group", "\(found.name) \(on ? "on" : "off")")
            return ControlResponse(ok: true, output: "\(ControlOutput.line(found.name)) is \(on ? "on" : "off")")
        case .log:
            let limit = min(max(request.count ?? ControlRequest.defaultLogEntries, 1), ControlRequest.maximumLogEntries)
            do {
                if let after = request.after {
                    let next = try await LogStream.poll(store: store, after: after)
                    return ControlResponse(ok: true, output: next.csv, cursor: next.cursor)
                }
                await flushPersistence()
                let entries = try await store.logEntries(LogQuery(), since: .distantPast, limit: limit)
                return ControlResponse(ok: true, output: ControlOutput.log(entries), cursor: entries.map(\.id).max() ?? 0)
            } catch {
                return Self.controlReply(error)
            }
        case .backup:
            do {
                return ControlResponse(ok: true, output: ControlOutput.escaped(String(decoding: try await backupData(), as: UTF8.self)))
            } catch {
                return Self.controlReply(error)
            }
        case .status:
            return ControlResponse(ok: true, output: ([
                "filter: \(ControlOutput.line(status.text))", "paused: \(pause.map { $0.until.map { "until \($0.formatted(.iso8601))" } ?? "yes" } ?? "no")",
                "mode: \(mode.title)", "lockdown: \(lockdown ? "on" : "off")",
                "rules: \(rules.count)", "findings: \(securityAlerts.count)",
            ] + (controlRulesProblem.map { ["not in force: \(ControlOutput.line($0))"] } ?? [])).joined(separator: "\n"))
        case .rulesList:
            let lines = rules.map { rule in
                "\(rule.id.uuidString)\t\(rule.action.rawValue)\t\(rule.isEnabled ? "enabled" : "disabled")\t\(rule.condition.summaryForCommandLine)"
            }
            return ControlResponse(ok: true, output: lines.joined(separator: "\n"))
        case .rulesExport:
            guard let data = try? exportRulesJSON() else { return ControlResponse(ok: false, output: "The rules could not be encoded") }
            return ControlResponse(ok: true, output: ControlOutput.escaped(String(decoding: data, as: UTF8.self)))
        case .alertsList:
            return ControlResponse(ok: true, output: ControlOutput.findings(securityAlerts, state: reviewLabel(of:)))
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
            auditControl("block", "\(target) for \(ttl) s", by: origin)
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
        var report: [String] = [], logged: [String] = []
        func note(_ line: () -> String) {
            report.append(line())
            logged.append(Localization.inEnglish { line() })
        }
        if let wanted = policy.defaultMode {
            if ManagementPolicy.stricter(wanted, than: mode) {
                setMode(wanted)
                note { tr("Set the mode to \(wanted.title)") }
            } else if wanted != mode {
                note { tr("Kept the stricter mode \(mode.title)") }
            }
        }
        if policy.lockdownOnCritical, !settings.autoLockdownOnCritical {
            updateSettings { $0.autoLockdownOnCritical = true }
            note { tr("Turned on automatic lockdown for critical findings") }
        }
        let names = policy.dnsBlockedSuffixes.filter { !settings.dnsBlockedSuffixes.contains($0) }
        if !names.isEmpty {
            updateSettings { $0.dnsBlockedSuffixes += names }
            note { tr("Added \(names.count) blocked DNS names") }
        }
        for text in policy.blocklistURLs {
            guard let url = URL(string: text), !blocklists.contains(where: { $0.remoteURL == url }) else { continue }
            do {
                try await subscribeToBlocklist(url: url)
                note { tr("Subscribed to \(text)") }
            } catch {
                note { tr("Could not subscribe to \(text): \(error.localizedDescription)") }
            }
        }
        auditLog?.append("profile applied", logged.joined(separator: "; "))
        return report
    }
}

extension RuleCondition {
    var summaryForCommandLine: String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return ControlOutput.escaped(String(decoding: (try? encoder.encode(self)) ?? Data(), as: UTF8.self))
    }
}
