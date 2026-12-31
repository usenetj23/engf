import Darwin
import ENGFRust
import Foundation

public struct DownloadOrigin: Sendable, Hashable {
    public var agent: String?
    public var date: Date?

    public init(agent: String?, date: Date?) { (self.agent, self.date) = (agent, date) }

    static let attribute = "com.apple.quarantine"
    static let maximumBytes = 1024

    public static func read(path: String) -> DownloadOrigin? {
        var value = [UInt8](repeating: 0, count: maximumBytes)
        let length = getxattr(path, attribute, &value, value.count, 0, 0)
        guard length > 0 else { return nil }
        return parse(Array(value.prefix(length)))
    }

    static func parse(_ value: [UInt8]) -> DownloadOrigin? {
        var reader = WireReader(value.withUnsafeBufferPointer { bytes in
            WireReader.filled { engf_quarantine_read(bytes.baseAddress, bytes.count, $0, $1) }
        })
        guard let agent = reader.optionalText(), let isDated = reader.flag(), let seconds = reader.number(Int64.self) else { return nil }
        return DownloadOrigin(agent: agent, date: isDated ? Date(timeIntervalSince1970: TimeInterval(seconds)) : nil)
    }

    public var text: String {
        let day = date?.formatted(date: .abbreviated, time: .omitted)
        switch (agent, day) {
        case let (agent?, day?): return tr("With \(agent), \(day)")
        case let (agent?, nil): return tr("With \(agent)")
        case let (nil, day?): return day
        case (nil, nil): return tr("Yes")
        }
    }
}
