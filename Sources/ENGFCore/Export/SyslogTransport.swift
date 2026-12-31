import CryptoKit
import Foundation

public enum SyslogTransport: String, Codable, CaseIterable, Sendable {
    case udp
    case tcp
    case tls

    public var title: String {
        switch self {
        case .udp: "UDP"
        case .tcp: "TCP"
        case .tls: "TLS"
        }
    }

    public var defaultPort: UInt16 { self == .tls ? 6514 : 514 }

    public var isConnection: Bool { self != .udp }
}

public enum SyslogFraming {
    public static func octetCounted(_ message: String) -> Data {
        let body = Data(message.utf8)
        return Data("\(body.count) ".utf8) + body
    }
}

public struct SyslogQueue: Sendable, Equatable {
    public static let defaultCapacity = 1000

    public let capacity: Int
    public private(set) var messages: [String] = []
    public private(set) var dropped = 0

    public init(capacity: Int = SyslogQueue.defaultCapacity) { self.capacity = max(1, capacity) }

    public var count: Int { messages.count }

    public mutating func enqueue(_ new: [String]) {
        messages.append(contentsOf: new)
        trim()
    }

    public mutating func requeueFront(_ old: [String]) {
        messages.insert(contentsOf: old, at: 0)
        trim()
    }

    public mutating func drain() -> [String] {
        defer { messages = [] }
        return messages
    }

    private mutating func trim() {
        let excess = messages.count - capacity
        guard excess > 0 else { return }
        messages.removeFirst(excess)
        dropped += excess
    }
}

public enum SyslogBackoff {
    public static let maximum: TimeInterval = 60

    public static func delay(afterFailures failures: Int) -> TimeInterval {
        guard failures > 0 else { return 0 }
        return min(maximum, pow(2, Double(min(failures - 1, 10))))
    }
}

public enum SyslogPin {
    public static func parse(_ text: String) -> Data? {
        let digits = text.filter { !$0.isWhitespace && $0 != ":" }
        guard digits.count == 64, digits.allSatisfy(\.isHexDigit) else { return nil }
        var bytes = Data()
        var index = digits.startIndex
        while index < digits.endIndex {
            let next = digits.index(index, offsetBy: 2)
            guard let byte = UInt8(digits[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        return bytes
    }

    public static func fingerprint(ofLeaf der: Data) -> Data { Data(SHA256.hash(data: der)) }

    public static func matches(leaf der: Data, pin: Data) -> Bool { fingerprint(ofLeaf: der) == pin }
}

public struct SyslogStatus: Sendable, Equatable {
    public enum State: String, Sendable { case idle, connecting, connected, waiting }

    public var state: State = .idle
    public var lastError: String?
    public var queued = 0
    public var dropped = 0
    public var sent = 0

    public init() {}

    public var summary: String {
        var parts: [String]
        switch state {
        case .idle: parts = [tr("Not connected")]
        case .connecting: parts = [tr("Connecting")]
        case .connected: parts = [tr("Connected")]
        case .waiting: parts = [tr("Waiting to reconnect")]
        }
        if queued > 0 { parts.append(tr("\(queued) queued")) }
        if dropped > 0 { parts.append(tr("\(dropped) dropped")) }
        if let lastError, state != .connected { parts.append(shown(lastError)) }
        return parts.joined(separator: ", ")
    }
}
