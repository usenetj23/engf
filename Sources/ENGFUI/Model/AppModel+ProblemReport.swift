import Foundation
import ENGFCore

extension AppModel {
    nonisolated static func ownNames() -> [String] {
        [NSUserName(), NSFullUserName(), Host.current().localizedName ?? "", ProcessInfo.processInfo.hostName]
    }

    func problemDiagnostics() async -> String {
        let report = ProblemReport.current(status: status, mode: mode)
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
        let text = report.diagnostics(log: log) + "\n\n\(counts)\nCrash reports: \(crashes.isEmpty ? "none found" : crashes.joined(separator: ", "))"
        return await Task.detached(priority: .userInitiated) { [text] in Redaction.apply(text, names: Self.ownNames()) }.value
    }
}
