import Foundation

public enum Redaction {
    public static func apply(_ text: String, names: [String]) -> String {
        var result = text.replacing(/\/Users\/[^\/\s"']+/, with: "/Users/<user>")
        result = result.replacing(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/, with: "<email>")
        result = result.replacing(/(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}/, with: "<address>")
        result = result.replacing(/(?:[0-9]{1,3}\.){3}[0-9]{1,3}/, with: "<address>")
        result = result.replacing(/(?:[0-9A-Fa-f]{0,4}:){4,7}[0-9A-Fa-f]{0,4}|(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?/, with: "<address>")
        result = result.replacing(/\b(?:[A-Za-z0-9-]+\.)+[A-Za-z][A-Za-z0-9-]{1,}\b/) { match in
            let name = String(match.output)
            return isPublicName(name) ? name : "<host>"
        }
        for name in names where name.count > 2 { result = result.replacingOccurrences(of: name, with: "<name>", options: .caseInsensitive) }
        return result
    }

    private static let identifierPrefixes = ["com.apple.", "io.github.usenetj23.", "org.sparkle-project."]
    private static let fileExtensions: Set<String> = ["swift", "sqlite", "json", "plist", "log", "mmdb", "dylib", "framework", "systemextension", "ips", "gz"]

    private static func isPublicName(_ name: String) -> Bool {
        if identifierPrefixes.contains(where: { name.hasPrefix($0) }) { return true }
        let last = name.split(separator: ".").last.map { $0.lowercased() } ?? ""
        if last == "app" { return name.contains(where: \.isUppercase) }
        return fileExtensions.contains(last)
    }
}
