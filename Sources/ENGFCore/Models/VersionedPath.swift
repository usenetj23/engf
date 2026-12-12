import Foundation

public enum VersionedPath {
    private static let wildcard = "*"

    private static func hasDigit(_ component: Substring) -> Bool {
        component.utf8.contains { (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }
    }

    private static func isVersion(_ component: Substring) -> Bool {
        hasDigit(component) && component.wholeMatch(of: /v?[0-9]+(\.[0-9]+)*[a-z]?([_+\-][0-9A-Za-z.]+)?/) != nil
    }

    private static func isVersionName(_ component: Substring) -> Bool {
        hasDigit(component) && component.wholeMatch(of: /[0-9]+\.[0-9]+\.[0-9]+/) != nil
    }

    public static func isPattern(_ path: String) -> Bool {
        path.utf8.contains(UInt8(ascii: "*")) && (path.contains("/*/") || path.hasSuffix("/*"))
    }

    public static func programName(_ path: String) -> String? {
        let parts = path.split(separator: "/")
        guard parts.count > 2, parts[parts.count - 2] == "versions",
              parts.last.map({ $0 == wildcard || isVersionName($0) }) == true else { return nil }
        return String(parts[parts.count - 3])
    }

    public static func pattern(for path: String) -> String? {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        let replaced = parts.enumerated().map { index, part in
            (index < parts.count - 1 ? isVersion(part) : isVersionName(part)) ? Substring(wildcard) : part
        }
        return replaced == parts ? nil : replaced.joined(separator: "/")
    }

    public static func exists(_ pattern: String) -> Bool {
        var found = [""]
        for part in pattern.split(separator: "/") {
            found = found.flatMap { folder -> [String] in
                guard part == wildcard else { return [folder + "/" + part] }
                let inside = (try? FileManager.default.contentsOfDirectory(atPath: folder.isEmpty ? "/" : folder)) ?? []
                return inside.filter { isVersion(Substring($0)) }.map { folder + "/" + $0 }
            }
        }
        return found.contains { FileManager.default.fileExists(atPath: $0) }
    }
}
