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
        switch (key, on) {
        case ("mode", _):
            guard let mode = Self.modeWords.first(where: { $0.word == value })?.mode else {
                return ControlResponse(ok: false, output: "mode is ask, allow or deny")
            }
            setMode(mode, by: .user)
        case ("lockdown", let on?): setLockdown(on, by: .user)
        case ("notifications", let on?): updateSettings(by: .user) { $0.notificationsEnabled = on }
        case ("dns-protection", let on?): updateSettings(by: .user) { $0.dnsProtectionEnabled = on }
        default: return controlSetAllowed(key, to: value)
        }
        auditLog?.append("command line setting", "\(key) \(value)")
        return ControlResponse(ok: true, output: controlSettings)
    }

    func controlCapture(_ target: String, isApplication: Bool, seconds: Int) async -> ControlResponse {
        var spec = CaptureSpec(seconds: seconds, maxPackets: 0)
        if isApplication {
            let found = knownApps(matching: target, exactly: true)
            guard found.count == 1 else { return ControlResponse(ok: false, output: "No single application with that name has connected") }
            let processes = await AppProcesses.ofAsync(executablePath: found[0].path)
            spec.processNames = processes.names
            spec.processIDs = processes.pids
        } else {
            guard IPAddress(target) != nil else { return ControlResponse(ok: false, output: "capture address needs an IP address") }
            spec.hosts = .init(values: target)
        }
        do {
            let id = try captures.start(spec)
            auditLog?.append("command line capture", "\(target) for \(seconds) s")
            return ControlResponse(ok: true, output: captures.record(id: id)?.path ?? "")
        } catch let error as CaptureSpec.Invalid {
            return ControlResponse(ok: false, output: error.message)
        } catch let error as CaptureCenter.Failure {
            return ControlResponse(ok: false, output: error.message)
        } catch {
            return ControlResponse(ok: false, output: error.localizedDescription)
        }
    }

    func controlRestore(_ path: String) -> ControlResponse {
        guard !isConfirmingRestore else { return ControlResponse(ok: false, output: "eNGF is already asking about a restore") }
        let backup: SettingsBackup
        do {
            let url = URL(fileURLWithPath: path)
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard path.hasPrefix("/"), values.isRegularFile == true, (values.fileSize ?? .max) <= SettingsBackup.maxBytes else {
                return ControlResponse(ok: false, output: "That is not a backup file")
            }
            backup = try SettingsBackup.decode(Data(contentsOf: url))
        } catch {
            return ControlResponse(ok: false, output: error.localizedDescription)
        }
        isConfirmingRestore = true
        Task {
            defer { isConfirmingRestore = false }
            guard confirmsControlRestore(backup) else { return }
            do {
                try await restoreBackup(backup)
                guard persistenceClosed else { return }
                auditLog?.append("command line restore", path)
                try Relaunch.now()
            } catch {
                fail("The backup was not restored", error.localizedDescription)
            }
        }
        return ControlResponse(ok: true, output: "Confirm the restore in eNGF")
    }

    func confirmsControlRestore(_ backup: SettingsBackup) -> Bool {
        confirmControlRestore(backup, whatRestoreWeakens(backup, takingEverything: false)) && inputGuard.allowsAction
    }

    static func askToRestore(_ backup: SettingsBackup, weakens: [String]) -> Bool {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Restore this backup?"
        alert.informativeText = "engfctl asks for it. The backup was made on \(backup.createdAt.formatted(date: .abbreviated, time: .shortened)) "
            + "and holds \(backup.rules.count) rules. It replaces what eNGF has now."
            + OnboardingSheet.opensUp(weakens, lead: "This also brings")
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Restore and Restart eNGF")
        alert.window.identifier = InputGuard.guardedAlert
        return alert.runVisibly() == .alertSecondButtonReturn
    }
}
