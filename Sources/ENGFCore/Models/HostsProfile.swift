import Foundation

public struct HostsProfile: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var content: String
    public var isEnabled: Bool

    public init(id: UUID = UUID(), name: String, content: String = "", isEnabled: Bool = false) {
        self.id = id; self.name = name; self.content = content; self.isEnabled = isEnabled
    }

    public static let maxProfiles = 100

    public static func keepingActive(incoming: [HostsProfile], local: [HostsProfile]) -> [HostsProfile] {
        var result = incoming.map { profile -> HostsProfile in var p = profile; p.isEnabled = false; return p }
        guard let active = local.first(where: \.isEnabled) else { return result }
        let index = result.firstIndex { $0.id == active.id } ?? result.endIndex
        result.removeAll { $0.id == active.id }
        result.insert(active, at: index)
        return result
    }
}

public enum HostsFile {
    public static let maxBytes = 1_000_000

    public struct Line: Sendable, Hashable {
        public var number: Int
        public var address: String
        public var names: [String]
    }

    public struct Problem: Sendable, Hashable {
        public var line: Int
        public var text: String
    }

    public struct Report: Sendable, Hashable {
        public var lines: [Line] = []
        public var problems: [Problem] = []
        public var mixedPublic: [String] = []
        public var isWritable = true
    }

    public static func analyze(_ content: String) -> Report {
        var report = Report()
        if content.utf8.count > maxBytes {
            report.isWritable = false
            report.problems.append(Problem(line: 0, text: "The file is larger than \(maxBytes / 1000) KB."))
        }
        if content.contains("\0") {
            report.isWritable = false
            report.problems.append(Problem(line: 0, text: "The text holds a null character."))
        }
        guard report.isWritable else { return report }
        for (index, raw) in content.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let number = index + 1
            let text = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
            let tokens = text.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard let first = tokens.first else { continue }
            let bare = first.split(separator: "%").first.map(String.init) ?? first
            guard IPAddress(bare) != nil else {
                report.problems.append(Problem(line: number, text: "“\(first)” is not an IP address."))
                continue
            }
            let names = Array(tokens.dropFirst())
            if names.isEmpty { report.problems.append(Problem(line: number, text: "No host name after \(first).")) }
            for name in names where !isHostName(name) {
                report.problems.append(Problem(line: number, text: "“\(name)” is not a host name."))
            }
            report.lines.append(Line(number: number, address: first, names: names))
        }
        let addresses = report.lines.compactMap { IPAddress($0.address.split(separator: "%").first.map(String.init) ?? $0.address) }
        let hasLocal = addresses.contains { $0.isLocalNetwork || $0.isLoopback }
        let publicOnes = addresses.filter { !($0.isLocalNetwork || $0.isLoopback) }
        if hasLocal, !publicOnes.isEmpty { report.mixedPublic = Array(Set(publicOnes.map(\.description))).sorted() }
        return report
    }

    public struct Span: Sendable, Hashable {
        public enum Kind: Sendable, Hashable { case address, name, comment, invalid }
        public var location: Int
        public var length: Int
        public var kind: Kind
    }

    public static func spans(in text: String) -> [Span] {
        let units = Array(text.utf16)
        var spans: [Span] = []
        var lineStart = 0
        while lineStart <= units.count {
            var lineEnd = lineStart
            while lineEnd < units.count, units[lineEnd] != 10, units[lineEnd] != 13 { lineEnd += 1 }
            let commentAt = units[lineStart..<lineEnd].firstIndex(of: 35)
            let codeEnd = commentAt ?? lineEnd
            var index = lineStart, isFirst = true
            while index < codeEnd {
                if units[index] == 32 || units[index] == 9 { index += 1; continue }
                var end = index
                while end < codeEnd, units[end] != 32, units[end] != 9 { end += 1 }
                let token = String(decoding: units[index..<end], as: UTF16.self)
                let kind: Span.Kind
                if isFirst {
                    kind = IPAddress(token.split(separator: "%").first.map(String.init) ?? token) != nil ? .address : .invalid
                } else {
                    kind = isHostName(token) ? .name : .invalid
                }
                spans.append(Span(location: index, length: end - index, kind: kind))
                isFirst = false
                index = end
            }
            if let commentAt { spans.append(Span(location: commentAt, length: lineEnd - commentAt, kind: .comment)) }
            lineStart = lineEnd + 1
        }
        return spans
    }

    static func isHostName(_ name: String) -> Bool {
        guard !name.isEmpty, name.utf8.count <= 253 else { return false }
        return name.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            !label.isEmpty && label.utf8.count <= 63 && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        }
    }

    public static func profiles(fromHostSwitch data: Data) throws -> [HostsProfile] {
        struct File: Decodable {
            struct Item: Decodable { var name: String; var content: String }
            var profiles: [Item]
        }
        guard data.count <= 20_000_000 else { throw CocoaError(.fileReadTooLarge) }
        let file = try JSONDecoder().decode(File.self, from: data)
        return file.profiles.prefix(HostsProfile.maxProfiles).compactMap { item in
            let name = item.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, analyze(item.content).isWritable else { return nil }
            return HostsProfile(name: name, content: item.content)
        }
    }
}
