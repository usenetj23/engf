import Foundation
import ENGFCore

nonisolated enum ReportCollectors {
    static func extensionLog(subsystem: String) -> String? {
        newestOutput(of: URL(fileURLWithPath: "/usr/bin/log"), arguments: ReportExtras.logArguments(subsystem: subsystem))
    }

    static func newestOutput(of executable: URL, arguments: [String], timeout: TimeInterval = 25) -> String? {
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        do { try process.run() } catch { return nil }
        let timer = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timer)
        let keep = ReportExtras.logReadLimitBytes * 2
        var data = Data()
        let handle = pipe.fileHandleForReading
        while true {
            let chunk = handle.availableData
            if chunk.isEmpty { break }
            data.append(chunk)
            if data.count > keep * 2 { data = Data(data.suffix(keep)) }
        }
        process.waitUntilExit()
        timer.cancel()
        if data.count > keep { data = Data(data.suffix(keep)) }
        let finished = process.terminationReason == .exit && process.terminationStatus == 0
        guard finished || !data.isEmpty else { return nil }
        let text = String(decoding: data, as: UTF8.self)
        if data.count < 400, text.localizedCaseInsensitiveContains("error") || text.localizedCaseInsensitiveContains("not permitted") { return nil }
        return text
    }

    static let diagnosticFolders = [
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/DiagnosticReports"),
        URL(fileURLWithPath: "/Library/Logs/DiagnosticReports"),
    ]

    static func crashReports(now: Date = Date(), folders: [URL] = diagnosticFolders) -> [(name: String, text: String)] {
        let fm = FileManager.default
        var found: [(file: ReportExtras.CrashFile, url: URL)] = []
        for folder in folders {
            for name in (try? fm.contentsOfDirectory(atPath: folder.path)) ?? [] where ReportExtras.isOwnCrashReport(name) {
                let url = folder.appendingPathComponent(name)
                if let date = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate {
                    found.append((ReportExtras.CrashFile(name: name, modified: date), url))
                }
            }
        }
        let chosen = ReportExtras.selectCrashReports(found.map(\.file), now: now)
        return chosen.compactMap { file in
            guard let url = found.first(where: { $0.file == file })?.url, let handle = try? FileHandle(forReadingFrom: url) else { return nil }
            defer { try? handle.close() }
            let data = (try? handle.read(upToCount: ReportExtras.crashFileLimitBytes * 2)) ?? Data()
            return (file.name, String(decoding: data, as: UTF8.self))
        }
    }
}
