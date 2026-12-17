import ENGFRust
import Foundation

public enum ApplicationProtocol: String, Sendable, Codable, Hashable, CaseIterable {
    case tls, http, http2, ssh, smtp, imap, pop3, ftp, dnsOverTCP, quic, rdp, smb, mqtt, modbus, bitTorrent, unknown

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
        case .bitTorrent: "BitTorrent"
        case .unknown: "Unknown"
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
    static let maximumDetail = 64

    public enum Result: Sendable, Equatable {
        case identified(IdentifiedProtocol)
        case needsBytes(Int)
    }

    public static func identify(_ input: [UInt8], outbound: Bool, datagram: Bool, limit: Int = maximumBytes,
                                incoming: Bool = false) -> Result {
        let isFromClient = outbound == !incoming
        let found = engf_inspect_identify(input, input.count, isFromClient, datagram, max(0, limit))
        switch found.outcome {
        case 1: return .needsBytes(found.length)
        case 2: return .identified(tls(input[..<found.length], fromClient: isFromClient, recordDetail: detail(found)))
        default: return .identified(IdentifiedProtocol(kind: kinds[Int(found.kind)], detail: detail(found)))
        }
    }

    private static let kinds = ApplicationProtocol.allCases
    private static let details = [nil, nil, "SSL 3.0", "SMB1", "SMB2 or later", "3.1", "3.1.1", "5", "version negotiation", "v1",
                                  "v1, Initial", "v2", "v2, Initial", "draft"]

    private static func detail(_ found: EngfFoundProtocol) -> String? {
        guard found.text_length > 0 else { return details[Int(found.detail)] }
        return withUnsafeBytes(of: found.text) { String(decoding: $0.prefix(Int(found.text_length)), as: UTF8.self) }
    }


    private static func tls(_ record: ArraySlice<UInt8>, fromClient: Bool, recordDetail: String?) -> IdentifiedProtocol {
        guard fromClient, let hello = TlsFingerprint.clientHello(record) else {
            let server = fromClient ? nil : TlsFingerprint.serverHelloVersion(record)
            return IdentifiedProtocol(kind: .tls, detail: server.map(versionText) ?? recordDetail)
        }
        var parts = [versionText(hello.version)]
        if let alpn = hello.alpnProtocols.first.map(printable), !alpn.isEmpty { parts.append(alpn) }
        return IdentifiedProtocol(kind: .tls, detail: parts.joined(separator: ", "), serverName: hello.sni.flatMap(validServerName))
    }

    public static let maximumRecord = 16_384

    private static func versionText(_ version: UInt16) -> String {
        switch version {
        case 0x0304: "1.3"
        case 0x0303: "1.2"
        case 0x0302: "1.1"
        case 0x0301: "1.0"
        case 0x0300: "SSL 3.0"
        default: "unknown version"
        }
    }

    private static func validServerName(_ sni: String) -> String? {
        let name = DomainName.normalize(sni)
        guard !name.isEmpty, IPAddress(name) == nil, DomainName.isValid(name) else { return nil }
        return name
    }

    static func printable(_ text: String) -> String {
        String(String.UnicodeScalarView(text.unicodeScalars.filter { (0x20 ... 0x7E).contains($0.value) }).prefix(maximumDetail))
            .trimmingCharacters(in: .whitespaces)
    }
}

extension ProtocolIdentifier {
    static func expected(port: UInt16, datagram: Bool) -> Set<ApplicationProtocol>? {
        if datagram { return port == 443 ? [.quic] : nil }
        switch port {
        case 443, 465, 853, 993, 995, 8883: return [.tls]
        case 80: return [.http, .http2]
        case 22: return [.ssh]
        case 21: return [.ftp]
        case 25, 587: return [.smtp]
        case 110: return [.pop3]
        case 143: return [.imap]
        case 53: return [.dnsOverTCP]
        case 445: return [.smb]
        case 1883: return [.mqtt]
        case 502: return [.modbus]
        case 3389: return [.rdp, .tls]
        default: return nil
        }
    }

    public static func mismatch(_ found: IdentifiedProtocol, port: UInt16, datagram: Bool) -> String? {
        guard let expected = expected(port: port, datagram: datagram), !expected.contains(found.kind) else { return nil }
        if found.kind == .unknown {
            guard !datagram, port == 443 else { return nil }
            return "Port 443 carries something that is not TLS"
        }
        let wanted = expected.map(\.title).sorted().joined(separator: " or ")
        return "\(found.kind.title) on port \(port), which is for \(wanted)"
    }
}
