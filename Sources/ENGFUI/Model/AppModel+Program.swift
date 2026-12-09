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
            fail("\(app.name) is no longer running", "Nothing was stopped.")
            return
        }
        auditLog?.append("program", "\(force ? "force quit" : "quit") \(app.path)")
        if !stopProcess(pid, force) {
            fail("Couldn’t stop \(app.name)", "macOS refused. Processes of the system and of other users cannot be stopped from here.")
        }
    }

    static func stop(pid: Int32, force: Bool) -> Bool {
        if let running = NSRunningApplication(processIdentifier: pid) { return force ? running.forceTerminate() : running.terminate() }
        return kill(pid, force ? SIGKILL : SIGTERM) == 0
    }
}
