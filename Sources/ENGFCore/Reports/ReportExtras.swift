import Foundation

public enum ReportExtra: String, CaseIterable, Identifiable, Sendable {
    case extensionLog, crashReports, permissions

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .extensionLog: tr("Filter extension log")
        case .crashReports: tr("Crash reports")
        case .permissions: tr("Permissions")
        }
    }

    public var help: String {
        switch self {
        case .extensionLog: tr("The last \(ReportExtras.logMinutes) minutes of the filter extension's log, with names and addresses removed")
        case .crashReports: tr("The contents of eNGF's own crash reports from the last \(ReportExtras.crashDays) days, with your user name, names and addresses removed")
        case .permissions: tr("Which permissions eNGF has, the state of the filter, DNS and routing extensions, and the login item")
        }
    }

    public var startsOn: Bool { self == .permissions }
}

public enum ReportExtras {
    public static let logMinutes = 30
    public static let crashDays = 7
    public static let logLimitBytes = 48_000
    public static let crashFileLimitBytes = 40_000
    public static let crashTotalLimitBytes = 96_000
    public static let maxCrashFiles = 3
    public static let logReadLimitBytes = 2_000_000


    public static func cap(_ text: String, bytes: Int, keepEnd: Bool) -> String {
        guard text.utf8.count > bytes else { return text }
        var lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        var kept: [String] = []
        var used = 0
        while let line = keepEnd ? lines.popLast() : (lines.isEmpty ? nil : lines.removeFirst()) {
            let size = line.utf8.count + 1
            if used + size > bytes {
                if kept.isEmpty {
                    let clipped = keepEnd ? String(decoding: Array(line.utf8.suffix(bytes)), as: UTF8.self) : String(decoding: Array(line.utf8.prefix(bytes)), as: UTF8.self)
                    kept.append(clipped)
                }
                break
            }
            kept.append(line)
            used += size
        }
        if keepEnd { kept.reverse() }
        let note = keepEnd ? "[earlier lines left out, size limit]" : "[rest left out, size limit]"
        return (keepEnd ? [note] + kept : kept + [note]).joined(separator: "\n")
    }

    public static func redacted(_ text: String, home: String, names: [String], bytes: Int, keepEnd: Bool) -> String {
        var result = cap(text, bytes: bytes * 2, keepEnd: keepEnd)
        if home.count > 1 { result = result.replacingOccurrences(of: home, with: "~") }
        result = Redaction.apply(result, names: names)
        return cap(result, bytes: bytes, keepEnd: keepEnd)
    }


    public static func logArguments(subsystem: String, minutes: Int = logMinutes) -> [String] {
        ["show", "--predicate", "subsystem == \"\(subsystem)\"", "--last", "\(minutes)m", "--style", "compact"]
    }

    public static func logSection(raw: String?, home: String, names: [String]) -> String {
        guard let raw else {
            return "Filter extension log: could not be read (macOS lets only administrators read it, or the log tool failed)."
        }
        let lines = raw.split(separator: "\n").filter { !$0.hasPrefix("Timestamp") && !$0.hasPrefix("Filtering the log data") }
        guard !lines.isEmpty else { return "Filter extension log, last \(logMinutes) minutes: no lines." }
        let body = redacted(lines.joined(separator: "\n"), home: home, names: names, bytes: logLimitBytes, keepEnd: true)
        return "Filter extension log, last \(logMinutes) minutes:\n\(body)"
    }


    public struct CrashFile: Sendable, Equatable {
        public var name: String
        public var modified: Date
        public init(name: String, modified: Date) { self.name = name; self.modified = modified }
    }

    public static func isOwnCrashReport(_ name: String) -> Bool {
        let lower = name.lowercased()
        guard lower.hasSuffix(".ips") || lower.hasSuffix(".crash") else { return false }
        return lower.hasPrefix("engf") || lower.hasPrefix("io.github.usenetj23.engf")
    }

    public static func selectCrashReports(_ files: [CrashFile], now: Date) -> [CrashFile] {
        let oldest = now.addingTimeInterval(-Double(crashDays) * 86_400)
        return Array(files.filter { isOwnCrashReport($0.name) && $0.modified >= oldest && $0.modified <= now.addingTimeInterval(3_600) }
            .sorted { $0.modified > $1.modified }.prefix(maxCrashFiles))
    }

    public static func crashSection(_ reports: [(name: String, text: String)], home: String, names: [String]) -> String {
        guard !reports.isEmpty else { return "Crash reports, last \(crashDays) days: none found." }
        var remaining = crashTotalLimitBytes
        var parts: [String] = []
        for report in reports where remaining > 200 {
            let body = redacted(report.text, home: home, names: names, bytes: min(crashFileLimitBytes, remaining), keepEnd: false)
            remaining -= body.utf8.count
            parts.append("--- \(Redaction.apply(report.name, names: names))\n\(body)")
        }
        return "Crash reports, last \(crashDays) days:\n" + parts.joined(separator: "\n\n")
    }


    public static func permissionsSection(_ states: [(name: String, state: String)]) -> String {
        "Permissions and extensions:\n" + states.map { "\($0.name): \($0.state)" }.joined(separator: "\n")
    }
}
