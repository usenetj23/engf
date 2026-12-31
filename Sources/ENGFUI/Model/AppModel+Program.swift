import AppKit
import ENGFCore

extension AppModel {
    func showRules(of app: AppIdentity) { navigate(to: .rules, search: app.name) }

    func showMonitor(of app: AppIdentity) {
        navigate(to: .networkMonitor)
        searchText = ""
        monitorFocusApp = app.ref()
    }

    static func bundleURL(of app: AppIdentity) -> URL? {
        guard let end = app.path.range(of: ".app/") else { return nil }
        return URL(fileURLWithPath: String(app.path[..<end.lowerBound]) + ".app")
    }

    func quitProgram(_ app: AppIdentity, pid: Int32, force: Bool) {
        guard pid > 1, pid != ProcessInfo.processInfo.processIdentifier else { return }
        guard processPath(pid) == app.path else {
            fail(tr("\(app.name) is no longer running"), tr("Nothing was stopped."))
            return
        }
        auditLog?.append("program", "\(force ? "force quit" : "quit") \(app.path)")
        if !stopProcess(pid, force) {
            fail(tr("Couldn’t stop \(app.name)"), tr("macOS refused. Processes of the system and of other users cannot be stopped from here."))
        }
    }

    func canDenyAndQuit(_ alert: PendingAlert) -> Bool {
        QuitPolicy.refusal(app: alert.app, pid: alert.pid, pidVersion: alert.pidVersion, ownPID: ProcessInfo.processInfo.processIdentifier,
                           ownTeamID: OwnSignature.teamID, ownBundleID: FilterIPC.appBundleID, ownBundlePath: Bundle.main.bundlePath) == nil
    }

    func denyAndQuit(_ alert: PendingAlert, decision: AlertDecision) async {
        await resolveAlert(alert, decision: decision)
        guard canDenyAndQuit(alert), let pid = alert.pid, let version = alert.pidVersion else { return }
        let execution = ProcessExecution(pid: pid, version: version)
        auditLog?.append("program", "deny and quit \(alert.app.path)")
        switch endExecution(execution) {
        case .asked: break
        case .gone: fail(tr("\(alert.app.name) is no longer running"), tr("The connection was denied. Nothing was stopped."))
        case .otherUser: fail(tr("Couldn’t quit \(alert.app.name)"), tr("The connection was denied. eNGF quits only programs of your own user."))
        case .refused: fail(tr("Couldn’t quit \(alert.app.name)"), tr("The connection was denied. macOS refused to stop the program."))
        }
    }

    enum EndOutcome: Equatable { case asked, gone, otherUser, refused }

    static func end(_ execution: ProcessExecution) -> EndOutcome {
        let running = NSRunningApplication(processIdentifier: execution.pid)
        guard let users = execution.users() else { return .gone }
        let me = getuid()
        guard users.real == me, users.effective == me else { return .otherUser }
        if let running { return running.terminate() ? .asked : .refused }
        switch execution.terminate() {
        case 0: return .asked
        case ESRCH: return .gone
        default: return .refused
        }
    }

    static func stop(pid: Int32, force: Bool) -> Bool {
        if let running = NSRunningApplication(processIdentifier: pid) { return force ? running.forceTerminate() : running.terminate() }
        return kill(pid, force ? SIGKILL : SIGTERM) == 0
    }
}
