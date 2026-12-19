import Foundation
import OSLog
import ENGFCore

nonisolated extension ProblemReport {
    static let logWindowMinutes = 30
    static let logLineLimit = 300

    static var appLogSubsystems: [String] { Array(Set([FilterIPC.appBundleID, "io.github.usenetj23.engf.app"])) }

    static func recentLog(subsystems: [String]) -> [String] {
        guard let store = try? OSLogStore(scope: .currentProcessIdentifier) else { return [] }
        let start = store.position(date: Date(timeIntervalSinceNow: -TimeInterval(logWindowMinutes * 60)))
        guard let entries = try? store.getEntries(at: start, matching: NSPredicate(format: "subsystem IN %@", subsystems)) else { return [] }
        let clock = Date.FormatStyle().hour(.twoDigits(amPM: .omitted)).minute(.twoDigits).second(.twoDigits)
        var lines: [String] = []
        for case let entry as OSLogEntryLog in entries {
            lines.append("\(entry.date.formatted(clock)) [\(entry.category)] \(entry.composedMessage)")
        }
        return Array(lines.suffix(logLineLimit))
    }
}
