import ENGFRust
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
        Tool.hosts.read(room: content.utf8.count * 2 + 1024, { $0.exactText(content) }) { r in
            let lines = r.list { r -> Line? in
                guard let number = r.number(UInt32.self), let address = r.text(), let names = r.texts() else { return nil }
                return Line(number: Int(number), address: address, names: names)
            }
            var isWritable = true
            let problems = r.list { r -> Problem? in
                guard let line = r.number(UInt32.self), let kind = r.number(UInt8.self), let text = r.text() else { return nil }
                if line == 0 { isWritable = false }
                return Problem(line: Int(line), text: sentence(kind, text))
            }
            guard let lines, let problems, let mixed = r.texts() else { return nil }
            return Report(lines: lines, problems: problems, mixedPublic: mixed, isWritable: isWritable)
        } ?? Report(isWritable: false)
    }

    private static func sentence(_ kind: UInt8, _ text: String) -> String {
        switch kind {
        case 0: tr("The file is larger than \(maxBytes / 1000) KB.")
        case 1: tr("The text holds a null character.")
        case 2: tr("“\(text)” is not an IP address.")
        case 3: tr("No host name after \(text).")
        default: tr("“\(text)” is not a host name.")
        }
    }

    public struct Span: Sendable, Hashable {
        public enum Kind: Sendable, Hashable { case address, name, comment, invalid }
        public var location: Int
        public var length: Int
        public var kind: Kind
    }

    public static func spans(in text: String) -> [Span] {
        Tool.hostParts.read(room: text.utf8.count * 2 + 1024, { $0.exactText(text) }) { r in
            r.list { r in
                guard let location = r.number(UInt32.self), let length = r.number(UInt32.self), let kind = r.number(UInt8.self) else { return nil }
                return Span(location: Int(location), length: Int(length), kind: kind == 0 ? .address : kind == 1 ? .name : kind == 2 ? .comment : .invalid)
            }
        } ?? []
    }

    public static func profiles(fromHostSwitch data: Data) throws -> [HostsProfile] {
        guard data.count <= 20_000_000 else { throw CocoaError(.fileReadTooLarge) }
        let read = data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            return WireReader.filled(room: bytes.count + 1024) { engf_host_profiles_read(bytes.baseAddress, bytes.count, $0, $1) }
        }
        var reader = WireReader(read)
        guard let found = reader.list({ item in item.text().flatMap { name in item.text().map { HostsProfile(name: name, content: $0) } } })
        else { throw CocoaError(.fileReadCorruptFile) }
        return found.filter { analyze($0.content).isWritable }
    }
}
