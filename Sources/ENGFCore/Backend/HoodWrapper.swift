import Darwin
import ENGFRust
import Foundation

public enum HoodWrapper {
    private static let maximumArguments = 32
    private static let maximumChildren = 16

    public static func isHood(path: String) -> Bool { (path as NSString).lastPathComponent == "hood" }

    static func wrappedTool(_ arguments: [String]) -> String? {
        let joined = Array(arguments.joined(separator: "\0").utf8)
        let bytes = WireReader.filled { engf_hood_tool(joined, joined.count, $0, $1) }
        return bytes.isEmpty ? nil : String(decoding: bytes, as: UTF8.self)
    }

    public static func describe(path: String, pid: Int32) -> String? {
        guard isHood(path: path), AppIdentityResolver.executablePath(pid: pid) == path else { return nil }
        let programs = children(of: pid).compactMap(AppIdentityResolver.executablePath(pid:))
        return line(named: InterpreterScript.arguments(pid: pid, limit: maximumArguments).flatMap(wrappedTool), programs: programs)
    }

    static func line(named: String?, programs: [String]) -> String? {
        if let first = programs.first {
            guard let tool = named ?? wrappedTool(["hood", "exec", first]) else { return tr("a program, which hood started (\(first))") }
            return tr("\(tool), which hood started (\(first))")
        }
        return named.map { tr("\($0), as hood says it runs it") }
    }

    private static func children(of pid: Int32) -> [Int32] {
        var pids = [Int32](repeating: 0, count: maximumChildren)
        let count = pids.withUnsafeMutableBytes { proc_listchildpids(pid, $0.baseAddress, Int32($0.count)) }
        return count > 0 ? Array(pids.prefix(min(Int(count), maximumChildren))) : []
    }
}
