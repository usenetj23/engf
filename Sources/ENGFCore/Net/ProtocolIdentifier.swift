import ENGFRust
import Foundation

public enum ApplicationProtocol: String, Sendable, Codable, Hashable, CaseIterable {
    case tls, http, http2, ssh, smtp, imap, pop3, ftp, dnsOverTCP, quic, rdp, smb, mqtt, modbus, s7comm, opcUA, bitTorrent, unknown

    public var title: String {
        switch self {
        case .tls: "TLS"
        case .http: "HTTP"
        case .http2: "HTTP/2"
        case .ssh: "SSH"
        case .smtp: "SMTP"
        case .imap: "IMAP"
        case .pop3: "POP3"
        case .ftp: "FTP"
        case .dnsOverTCP: "DNS over TCP"
        case .quic: "QUIC"
        case .rdp: "Remote Desktop"
        case .smb: "SMB"
        case .mqtt: "MQTT"
        case .modbus: "Modbus/TCP"
        case .s7comm: "S7comm"
        case .opcUA: "OPC UA"
        case .bitTorrent: "BitTorrent"
        case .unknown: stored("Unknown")
        }
    }
}

public struct IdentifiedProtocol: Sendable, Codable, Hashable {
    public var kind: ApplicationProtocol
    public var detail: String?
    public var serverName: String?

    public init(kind: ApplicationProtocol, detail: String? = nil, serverName: String? = nil) {
        self.kind = kind; self.detail = detail; self.serverName = serverName
    }

    public var title: String {
        guard let detail, !detail.isEmpty else { return kind.title }
        return "\(kind.title) (\(detail))"
    }
}

public enum ProtocolIdentifier {
    public static let maximumBytes = 2048
    public static let maximumRecord = 16_384

    public enum Result: Sendable, Equatable {
        case identified(IdentifiedProtocol)
        case needsBytes(Int)
    }

    public static func identify(_ input: [UInt8], outbound: Bool, datagram: Bool, limit: Int = maximumBytes,
                                incoming: Bool = false) -> Result {
        let found = engf_inspect_identify(input, input.count, outbound != incoming, datagram, max(0, limit))
        return found.outcome == 1 ? .needsBytes(found.length) : .identified(described(found))
    }

    static let kinds = ApplicationProtocol.allCases
    private static let details = [nil, nil, "SSL 3.0", "SMB1", "SMB2 or later", "3.1", "3.1.1", "5", "version negotiation", "v1",
                                  "v1, Initial", "v2", "v2, Initial", "draft", "S7comm-plus", "1.3", "1.2", "1.1", "1.0", "unknown version"]

    static func described(_ found: EngfFoundProtocol) -> IdentifiedProtocol {
        let text = found.text_length == 0 ? nil : withUnsafeBytes(of: found.text) { String(decoding: $0.prefix(Int(found.text_length)), as: UTF8.self) }
        let name = found.name_length == 0 ? nil : withUnsafeBytes(of: found.name) { String(decoding: $0.prefix(Int(found.name_length)), as: UTF8.self) }
        let detail = switch (details[Int(found.detail)], text) {
        case (let known?, let text?): "\(known), \(text)"
        case (let known, let text): known ?? text
        }
        return IdentifiedProtocol(kind: kinds[Int(found.kind)], detail: detail, serverName: name)
    }

    static func expected(port: UInt16, datagram: Bool) -> [ApplicationProtocol]? {
        var found: [UInt8] = [0, 0]
        let count = engf_inspect_expected(port, datagram, &found, found.count)
        return count == 0 ? nil : found.prefix(count).map { kinds[Int($0)] }
    }

    public static func mismatch(_ found: IdentifiedProtocol, port: UInt16, datagram: Bool) -> String? {
        guard let number = kinds.firstIndex(of: found.kind), engf_inspect_is_mismatch(UInt8(number), port, datagram) else { return nil }
        return mismatchText(found.kind, port: port, datagram: datagram)
    }

    static func mismatchText(_ found: ApplicationProtocol, port: UInt16, datagram: Bool) -> String {
        if found == .unknown { return stored("Port 443 carries something that is not TLS") }
        let wanted = (expected(port: port, datagram: datagram) ?? []).map(\.title), carried = found.title, number = String(port)
        let first = wanted.first ?? "", last = wanted.last ?? ""
        return wanted.count > 1 ? stored("\(carried) on port \(number), which is for \(first) or \(last)")
            : stored("\(carried) on port \(number), which is for \(first)")
    }
}
