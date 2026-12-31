import AppKit
import ENGFCore

extension AppModel {
    static let modeWords: [(word: String, mode: OperatingMode)] = [("ask", .alert), ("allow", .silentAllow), ("deny", .silentDeny)]

    var controlSettings: String {
        func word(_ on: Bool) -> String { on ? "on" : "off" }
        return [
            "mode\t\(Self.modeWords.first { $0.mode == mode }?.word ?? mode.rawValue)",
            "lockdown\t\(word(lockdown))",
            "notifications\t\(word(settings.notificationsEnabled))",
            "dns-protection\t\(word(settings.dnsProtectionEnabled))",
        ].joined(separator: "\n")
    }

    func controlSet(_ key: String, to value: String) -> ControlResponse {
        let on: Bool? = value == "on" ? true : value == "off" ? false : nil
        let shown = lastError
        lastError = nil
        defer { lastError = lastError ?? shown }
        switch (key, on) {
        case ("mode", _):
            guard let mode = Self.modeWords.first(where: { $0.word == value })?.mode else {
                return ControlResponse(ok: false, output: "mode is ask, allow or deny")
            }
            setMode(mode, by: .user)
        case ("lockdown", let on?): setLockdown(on, by: .user)
        case ("notifications", _), ("dns-protection", _):
            let response = controlSetAllowed(key, to: value)
            return response.ok ? ControlResponse(ok: true, output: controlSettings) : response
        default: return controlSetAllowed(key, to: value)
        }
        if let error = lastError {
            lastError = nil
            return Self.controlReply(ControlFailure(message: error.message, exit: ControlExit.refused))
        }
        auditControl("setting", "\(key) \(value)")
        return ControlResponse(ok: true, output: controlSettings)
    }

    func controlCapture(_ target: String, isApplication: Bool, seconds: Int) async -> ControlResponse {
        var spec = CaptureSpec(seconds: seconds, maxPackets: 0)
        if isApplication {
            let found = knownApps(matching: target, exactly: true)
            guard found.count == 1 else { return ControlResponse(ok: false, output: "No single application with that name has connected") }
            let processes = await AppProcesses.ofAsync(executablePath: found[0].path)
            if let refusal = controlRefusal(of: ControlRequest(command: .captureApplication, target: target)) { return refusal }
            spec.processNames = processes.names
            spec.processIDs = processes.pids
        } else {
            guard IPAddress(target) != nil else { return ControlResponse(ok: false, output: "capture address needs an IP address") }
            spec.hosts = .init(values: target)
        }
        do {
            let id = try captures.start(spec)
            auditControl("capture", "\(target) for \(seconds) s")
            return ControlResponse(ok: true, output: captures.record(id: id)?.path ?? "")
        } catch let error as CaptureSpec.Invalid {
            return ControlResponse(ok: false, output: error.message)
        } catch let error as CaptureCenter.Failure {
            return ControlResponse(ok: false, output: error.message)
        } catch {
            return ControlResponse(ok: false, output: error.localizedDescription)
        }
    }

    func controlRestore(_ path: String, from caller: ControlCaller?) -> ControlResponse {
        if let failure = controlQuestionObstacle(from: caller) { return Self.controlReply(failure) }
        let backup: SettingsBackup
        do {
            let url = URL(fileURLWithPath: path)
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard path.hasPrefix("/"), values.isRegularFile == true, (values.fileSize ?? .max) <= SettingsBackup.maxBytes else {
                return ControlResponse(ok: false, output: "That is not a backup file")
            }
            backup = controlRestorable(try SettingsBackup.decode(Data(contentsOf: url)))
        } catch {
            return Self.controlReply(error)
        }
        let changes: [String]
        do { changes = try controlRestoreLines(backup) } catch {
            return Self.controlReply(error as? ControlFailure ?? Self.cannotShow())
        }
        let ticket: UInt64
        switch controlDesk.open(for: caller?.programs ?? [], controlNow(nil)) {
        case .success(let opened): ticket = opened
        case .failure(let notice): return Self.controlReply(Self.controlFailure(notice))
        }
        Localization.$taskLanguage.withValue(nil) { _ = Task {
            defer { controlDesk.close(ticket) }
            guard await confirmsControlRestore(backup, changing: changes, of: path, on: ticket) else { return }
            do {
                try await restoreBackup(backup)
                guard isRestored else { return }
                auditControl("restore", path)
                try Relaunch.now()
            } catch {
                fail(tr("The backup was not restored"), error.localizedDescription)
            }
        } }
        return ControlResponse(ok: true, output: "Confirm the restore in eNGF")
    }

    func confirmsControlRestore(_ backup: SettingsBackup, changing changes: [String], of path: String = "", on ticket: UInt64) async -> Bool {
        let ending = controlQuestionEnding(ticket, nil)
        let given = await confirmControlRestore(backup, changes, { [inputGuard] in inputGuard.allows(pressByHand: $0) }, ending)
        let answer = controlDesk.answer(ticket, given, mayAct: inputGuard.allowsAction, controlNow(nil))
        auditControlAnswer(answer, to: "restore \(path)")
        guard answer == .approved else { return false }
        let isSame = controlRefusal(of: ControlRequest(command: .restore, target: path)) == nil && (try? controlRestoreLines(backup)) == changes
        return controlDesk.takes(ticket, isSame: isSame)
    }

    static func askToRestore(_ backup: SettingsBackup, changes: [String], mayAct: @escaping @MainActor (Bool) -> Bool,
                             ending: @escaping @MainActor () -> ControlAnswer?) async -> ControlAnswer {
        await ControlQuestionAlert.present(restoreAlert(backup, changes: changes), mayAct: mayAct, ending: ending)
    }

    static func restoreAlert(_ backup: SettingsBackup, changes: [String]) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = tr("Restore this backup?")
        alert.informativeText = tr("engfctl asks for it. The backup was made on \(backup.createdAt.formatted(Date.FormatStyle(date: .abbreviated, time: .shortened, locale: Localization.locale))) and holds \(backup.rules.count) rules. It replaces what eNGF has now.")
        if !changes.isEmpty { alert.accessoryView = ControlQuestionAlert.list(changes) }
        alert.addButton(withTitle: tr("Cancel"))
        alert.addButton(withTitle: tr("Restore and Restart eNGF"))
        return alert
    }
}
