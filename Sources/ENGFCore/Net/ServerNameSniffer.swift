import Foundation

public enum ServerNameSniffer {
    public enum Result: Equatable, Sendable {
        case name(String)
        case needsBytes(Int)
        case none
    }

    private static let headerLength = 5
    private static let maxRecordLength = 16_384
    private static let handshake: UInt8 = 0x16, majorVersion: UInt8 = 3

    public static func read(_ bytes: [UInt8]) -> Result {
        guard bytes.first == handshake, bytes.count < 2 || bytes[1] == majorVersion else { return .none }
        guard bytes.count >= headerLength else { return .needsBytes(headerLength) }
        let length = Int(bytes[3]) << 8 | Int(bytes[4])
        guard length <= maxRecordLength else { return .none }
        guard bytes.count >= headerLength + length else { return .needsBytes(headerLength + length) }
        guard let sni = TlsFingerprint.clientHello(bytes[0..<headerLength + length])?.sni else { return .none }
        let name = DomainName.normalize(sni)
        guard !name.isEmpty, IPAddress(name) == nil, DomainName.isValid(name) else { return .none }
        return .name(name)
    }

    public static func denial(of request: ConnectionRequest, named name: String, engine: RuleEngine, now: Date = Date()) -> Verdict? {
        var named = request
        named.host = name
        let verdict = engine.evaluate(named, now: now)
        return verdict.action == .deny ? verdict : nil
    }
}

public struct ServerNameReader: Sendable {
    private var bytes: [UInt8] = []
    private static let limit = 5 + 16_384

    public init() {}

    public mutating func read(_ chunk: [UInt8], at offset: Int) -> ServerNameSniffer.Result {
        guard offset >= 0, offset <= bytes.count else { return .none }
        bytes.removeSubrange(offset...)
        bytes.append(contentsOf: chunk.prefix(Self.limit - offset))
        return ServerNameSniffer.read(bytes)
    }
}
