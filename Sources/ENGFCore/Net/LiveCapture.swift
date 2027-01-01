import Foundation

public enum LiveCapture {
    public static let durationSeconds = 60
    static let stopGraceSeconds = 2

    public enum CommandError: Error, Equatable, Sendable {
        case invalidUserName
        case invalidInput
    }

    public static let defaultTool = "/usr/sbin/tcpdump"

    public static func isValidUserName(_ name: String) -> Bool {
        guard let first = name.unicodeScalars.first, first != "-", name.utf8.count <= 255 else { return false }
        return name.unicodeScalars.allSatisfy { scalar in
            scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || "._-".unicodeScalars.contains(scalar))
        }
    }

    public static func shellQuoted(_ text: String) -> String {
        "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func containsUnsafeCharacters(_ text: String) -> Bool {
        text.contains("\r") || text.contains("\n") || text.contains("\0")
    }

    public static func shellCommand(spec: CaptureSpec, path: String, user: String, stopFile: String,
                                    tool: String = defaultTool) throws -> String {
        try spec.validate()
        guard isValidUserName(user) else { throw CommandError.invalidUserName }
        guard !containsUnsafeCharacters(path), !containsUnsafeCharacters(stopFile), !containsUnsafeCharacters(tool) else {
            throw CommandError.invalidInput
        }
        var options = "-i \(spec.interface)"
        if let processes = try spec.processExpression() { options = "-i pktap,all -Q \(shellQuoted(processes))" }
        if spec.maxPackets > 0 { options += " -c \(spec.maxPackets)" }
        if spec.snaplen > 0 { options += " -s \(spec.snaplen)" }
        return script(options: options, path: path, filter: try spec.filterExpression(), user: user,
                      seconds: spec.seconds, stopFile: stopFile, tool: tool)
    }

    private static func script(options: String, path: String, filter: String, user: String, seconds: Int,
                               stopFile: String?, tool: String) -> String {
        var command = "\(tool) -q -U -Z \(shellQuoted(user)) \(options) -w \(shellQuoted(path))"
        if !filter.isEmpty { command += " \(shellQuoted(filter))" }
        var wait = "[ $n -lt \(seconds) ] && kill -0 $pid 2>/dev/null"
        if let stopFile { wait += " && [ ! -e \(shellQuoted(stopFile)) ]" }
        return command + " 2>&1 >/dev/null & pid=$!; n=0; while \(wait); do sleep 1; n=$((n+1)); done;"
            + " kill -TERM $pid 2>/dev/null || { wait $pid; exit $?; };"
            + " sleep \(stopGraceSeconds); kill -KILL $pid 2>/dev/null && { wait $pid 2>/dev/null; exit 0; }; wait $pid"
    }

    public static func droppedPackets(in output: String) -> Int? {
        for line in output.split(whereSeparator: \.isNewline) where line.hasSuffix("dropped by kernel") {
            return line.split(separator: " ").first.flatMap { Int($0) }
        }
        return nil
    }

    public static func appleScript(running shell: String) -> String {
        let escaped = shell.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\r", with: "\\r").replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\0", with: "")
        return "do shell script \"\(escaped)\" with administrator privileges"
    }

    public static func prepareOutput(at url: URL) throws {
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        try FileManager.default.removeItem(at: url)
    }

    public static func succeeded(status: Int32, fileExists: Bool) -> Bool {
        status == 0 && fileExists
    }
}
