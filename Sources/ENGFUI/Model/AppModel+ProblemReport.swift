import Foundation
import ENGFCore

extension AppModel {
    nonisolated static func ownNames() -> [String] {
        [NSUserName(), NSFullUserName(), Host.current().localizedName ?? "", ProcessInfo.processInfo.hostName]
    }

    func problemDiagnostics() async -> String {
        let report = Localization.inEnglish { ProblemReport.current(status: status, mode: mode) }
        let subsystems = ProblemReport.appLogSubsystems
        let counts = "Rules: \(rules.count), blocklists: \(blocklists.count), profiles: \(profiles.count), "
            + "order: \(evaluationOrder == nil ? "by application" : "top to bottom")"
        let (log, crashes) = await Task.detached(priority: .userInitiated) {
            let folders = [FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/DiagnosticReports"),
                           URL(fileURLWithPath: "/Library/Logs/DiagnosticReports")]
            let crashes = folders.flatMap { (try? FileManager.default.contentsOfDirectory(atPath: $0.path)) ?? [] }
                .filter { $0.hasPrefix("eNGF") || $0.hasPrefix("io.github.usenetj23.engf") }.sorted().suffix(10)
            return (ProblemReport.recentLog(subsystems: subsystems), Array(crashes))
        }.value
        let text = Localization.inEnglish { report.diagnostics(log: log) } + "\n\n\(counts)\nCrash reports: \(crashes.isEmpty ? "none found" : crashes.joined(separator: ", "))"
        return await Task.detached(priority: .userInitiated) { [text] in Redaction.apply(text, names: Self.ownNames()) }.value
    }

    func reportExtra(_ extra: ReportExtra) async -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let names = Self.ownNames()
        switch extra {
        case .extensionLog:
            let raw = await Task.detached(priority: .userInitiated) { ReportCollectors.extensionLog(subsystem: FilterIPC.extensionBundleID) }.value
            return await Task.detached { Localization.inEnglish { ReportExtras.logSection(raw: raw, home: home, names: names) } }.value
        case .crashReports:
            return await Task.detached(priority: .userInitiated) {
                Localization.inEnglish { ReportExtras.crashSection(ReportCollectors.crashReports(), home: home, names: names) }
            }.value
        case .permissions:
            let access = await SystemNotifier.access()
            return Localization.inEnglish { ReportExtras.permissionsSection(permissionStates(notifications: access)) }
        }
    }

    func permissionStates(notifications: NotificationAccess) -> [(name: String, state: String)] {
        func access(_ a: NotificationAccess) -> String { a == .allowed ? "allowed" : a == .denied ? "not allowed" : "not asked" }
        let health: String = switch extensionHealth.state(now: clock()) {
        case .notConnected: "not connected"
        case .inSync: "connected, rules in sync"
        case .drifted: "connected, rules not in sync"
        case .silent: "not answering"
        }
        let dns: String = switch dnsProxyState {
        case .inactive: "inactive"
        case .active: "active"
        case .failed(let reason): "failed (\(reason))"
        }
        let routing: String = switch routingState {
        case .inactive: "inactive"
        case .starting: "starting"
        case .active: "active"
        case .failed(let reason): "failed (\(reason))"
        }
        let login: String = switch loginItemStatus {
        case .enabled: "enabled"
        case .disabled: "off"
        case .requiresApproval: "waiting for approval in System Settings"
        }
        let location: String = wifiNameAccess == .authorised ? "allowed" : wifiNameAccess == .denied ? "not allowed" : "not asked"
        let reason = filterStatusDetail.map { [(name: "Why not filtering", state: $0)] } ?? []
        return [("Network filter", status.text)] + reason + [
            ("Filter extension", health),
            ("DNS proxy", dns),
            ("Transparent proxy (routing)", routing),
            ("Notifications", access(notifications)),
            ("Location (Wi-Fi names)", location),
            ("Login item", login),
            ("Hosts file written without a password", hostsCanWrite ? "granted" : "not granted"),
        ]
    }
}
