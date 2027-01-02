import ENGFRust
import Foundation

public enum ServerNameSniffer {
    public enum Result: Equatable, Sendable {
        case name(String)
        case needsBytes(Int)
        case none
    }

    public static func read(_ bytes: [UInt8]) -> Result {
        result { engf_tls_server_name(bytes, bytes.count, $0, $1) }
    }

    static func result(_ ask: (UnsafeMutablePointer<UInt8>?, Int) -> Int) -> Result {
        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 256) { room in
            room.initialize(repeating: 0)
            let length = ask(room.baseAddress, room.count)
            if length < 0 { return .needsBytes(-length) }
            return length == 0 ? .none : .name(String(decoding: room.prefix(length), as: UTF8.self))
        }
    }

    public static func denial(of request: ConnectionRequest, named name: String, aliases: [String] = [], engine: RuleEngine, now: Date = Date()) -> Verdict? {
        if let host = request.host, DomainName.normalize(host) == name { return nil }
        var named = request
        named.host = name
        named.aliases = [name: aliases]
        let verdict = engine.evaluate(named, now: now)
        guard verdict.action == .deny, request.host == nil || namesServers(verdict.source, engine) else { return nil }
        return verdict
    }

    private static func namesServers(_ source: Verdict.Source, _ engine: RuleEngine) -> Bool {
        switch source {
        case .blocklist, .vpnKillSwitch: return true
        case .rule(let id):
            switch engine.configuration.rules.first(where: { $0.id == id })?.condition.server {
            case .host, .domain, .regex, .group: return true
            default: return false
            }
        default: return false
        }
    }
}

public struct ServerNameReader: Sendable {
    private final class Storage: @unchecked Sendable {
        let reader: OpaquePointer
        init(_ reader: OpaquePointer) { self.reader = reader }
        deinit { engf_tls_names_free(reader) }
    }

    private var storage = Storage(engf_tls_names_new())

    private var datagrams = QUICNameReader()

    public init() {}

    public mutating func read(datagram: [UInt8]) -> ServerNameSniffer.Result { datagrams.read(datagram) }

    public mutating func read(_ chunk: [UInt8], at offset: Int) -> ServerNameSniffer.Result {
        if !isKnownUniquelyReferenced(&storage) { storage = Storage(engf_tls_names_copy(storage.reader)) }
        return ServerNameSniffer.result { engf_tls_names_read(storage.reader, chunk, chunk.count, Int64(offset), $0, $1) }
    }
}
