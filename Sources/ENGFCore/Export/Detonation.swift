import Foundation

public enum Detonation {
    public static let maxFiles = 20
    public static let maxTotalBytes = 64 * 1_048_576
    public static let maxOutputBytes = 4_096

    public struct Report: Sendable, Equatable, Codable {
        public var exitCode: Int32?
        public var output: String
    }

    public static func capture(_ alert: SecurityAlert, connections: some Collection<Connection>, in directory: URL) throws -> URL? {
        let flows = connections.filter { $0.endpoint.host == alert.entity || $0.endpoint.ip == alert.entity }
        guard !flows.isEmpty else { return nil }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let name = "\(alert.kind.rawValue)-\(ConfigurationWatch.digest(of: Data(alert.id.utf8)).prefix(16)).pcap"
        let url = directory.appendingPathComponent(name)
        try? FileManager.default.removeItem(at: url)
        guard FileManager.default.createFile(atPath: url.path, contents: PcapWriter.data(connections: flows),
                                             attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        prune(directory, keeping: url)
        return url
    }

    public static func removeAll(in directory: URL) {
        let files = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        for file in files where file.pathExtension == "pcap" || file.lastPathComponent == resultsName { try? FileManager.default.removeItem(at: file) }
    }

    public static let resultsName = "results.json"

    private static func prune(_ directory: URL, keeping newest: URL) {
        let keys: [URLResourceKey] = [.contentModificationDateKey, .fileSizeKey]
        let files = ((try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: keys)) ?? [])
            .filter { $0.pathExtension == "pcap" }
            .map { url -> (url: URL, date: Date, size: Int) in
                let values = try? url.resourceValues(forKeys: Set(keys))
                return (url, values?.contentModificationDate ?? .distantPast, values?.fileSize ?? 0)
            }
            .sorted { ($0.url.lastPathComponent == newest.lastPathComponent ? .distantFuture : $0.date)
                > ($1.url.lastPathComponent == newest.lastPathComponent ? .distantFuture : $1.date) }
        var total = 0
        for (index, file) in files.enumerated() {
            total += file.size
            if index >= maxFiles || (total > maxTotalBytes && index > 0) { try? FileManager.default.removeItem(at: file.url) }
        }
    }

    public static func analyze(with path: String, capture: URL, timeout: TimeInterval = 120) async -> Report {
        guard path.hasPrefix("/"), FileManager.default.isExecutableFile(atPath: path) else {
            return Report(exitCode: nil, output: stored("The analyzer is not an executable file: \(path)"))
        }
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: path)
                process.arguments = [capture.path]
                process.environment = ["PATH": "/usr/bin:/bin"]
                let pipe = Pipe()
                process.standardOutput = pipe
                process.standardError = pipe
                process.standardInput = FileHandle.nullDevice
                do { try process.run() } catch {
                    continuation.resume(returning: Report(exitCode: nil, output: error.localizedDescription))
                    return
                }
                let pid = process.processIdentifier
                let deadline = Date(timeIntervalSinceNow: timeout)
                let output = drain(pipe.fileHandleForReading, until: deadline)
                while process.isRunning, Date() < deadline { usleep(20_000) }
                if process.isRunning { kill(pid, SIGKILL) }
                process.waitUntilExit()
                continuation.resume(returning: Report(exitCode: process.terminationStatus,
                                                      output: String(decoding: output, as: UTF8.self)))
            }
        }
    }

    private static func drain(_ handle: FileHandle, until deadline: Date) -> Data {
        var kept = Data()
        var descriptor = pollfd(fd: handle.fileDescriptor, events: Int16(POLLIN), revents: 0)
        while case let left = deadline.timeIntervalSinceNow, left > 0 {
            let ready = poll(&descriptor, 1, Int32(min(left * 1_000, 60_000).rounded(.up)))
            if ready < 0 && errno != EINTR { break }
            guard ready > 0 else { continue }
            let chunk = handle.availableData
            guard !chunk.isEmpty else { break }
            if kept.count < maxOutputBytes { kept.append(chunk.prefix(maxOutputBytes - kept.count)) }
        }
        return kept
    }
}
