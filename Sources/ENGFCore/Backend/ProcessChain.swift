import Darwin
import Foundation

public enum ProcessChain {
    private static let maximumDepth = 8
    private static let maximumArguments = 64
    private static let maximumLength = 1_000

    public static func commandLine(pid: Int32) -> String? {
        guard let arguments = InterpreterScript.arguments(pid: pid, limit: maximumArguments), !arguments.isEmpty else { return nil }
        let line = arguments.joined(separator: " ")
        return line.count > maximumLength ? String(line.prefix(maximumLength)) + "…" : line
    }

    public static func parents(of pid: Int32) -> [String] {
        var paths: [String] = []
        var current = pid
        while paths.count < maximumDepth, let next = parent(of: current), next > 1, next != current {
            guard let path = AppIdentityResolver.executablePath(pid: next) else { break }
            paths.append(path)
            current = next
        }
        return paths
    }

    public static func startTime(of pid: Int32) -> Date? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(info.pbi_start_tvsec))
    }

    private static func parent(of pid: Int32) -> Int32? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return Int32(info.pbi_ppid)
    }
}
