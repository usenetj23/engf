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
        let bytes = input.prefix(max(0, limit))
        if datagram { return .identified(IdentifiedProtocol(kind: quic(bytes) ?? .unknown, detail: quicDetail(bytes))) }
        if let tls = tls(bytes, fromClient: outbound == !incoming, limit: limit) { return tls }
        let found = (outbound == !incoming) ? clientFirst(bytes) : serverFirst(bytes)
        return .identified(found ?? IdentifiedProtocol(kind: .unknown))
    }


    private static func tls(_ bytes: ArraySlice<UInt8>, fromClient: Bool, limit: Int) -> Result? {
        if bytes.count < 3, bytes.first == 0x16, bytes.count == 1 || bytes[bytes.startIndex + 1] == 0x03 { return .needsBytes(5) }
        guard bytes.count >= 3, bytes[bytes.startIndex] == 0x16, bytes[bytes.startIndex + 1] == 0x03,
              bytes[bytes.startIndex + 2] <= 0x04 else { return nil }
        let start = bytes.startIndex
        guard bytes.count >= 5 else { return .needsBytes(5) }
        let length = Int(bytes[start + 3]) << 8 | Int(bytes[start + 4])
        guard length > 0, length <= maximumRecord else { return nil }
        let total = 5 + length
        let version = recordVersion(bytes[start + 2])
        guard bytes.count >= total else {
            if total > limit { return .identified(IdentifiedProtocol(kind: .tls, detail: version)) }
            return .needsBytes(total)
        }
        guard fromClient, let hello = TlsFingerprint.clientHello(bytes[start ..< start + total]) else {
            let server = fromClient ? nil : TlsFingerprint.serverHelloVersion(bytes[start ..< start + total])
            return .identified(IdentifiedProtocol(kind: .tls, detail: server.map(versionText) ?? version))
        }
        var parts = [versionText(hello.version)]
        if let alpn = hello.alpnProtocols.first.map(printable), !alpn.isEmpty { parts.append(alpn) }
        return .identified(IdentifiedProtocol(kind: .tls, detail: parts.joined(separator: ", "),
                                              serverName: hello.sni.flatMap(validServerName)))
    }

    public static let maximumRecord = 16_384

    private static func recordVersion(_ minor: UInt8) -> String? {
        minor == 0 ? "SSL 3.0" : nil
    }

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


    private static let methods = ["GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"]
        .map { Array($0.utf8) + [0x20] }
    private static let http2Preface = Array("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
    private static let bitTorrentHeader = [UInt8(19)] + Array("BitTorrent protocol".utf8)

    private static func clientFirst(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        if let ssh = ssh(bytes) { return ssh }
        if starts(bytes, with: http2Preface) || (bytes.count >= 4 && starts(http2Preface[...], with: Array(bytes))) {
            return IdentifiedProtocol(kind: .http2)
        }
        if let method = methods.first(where: { starts(bytes, with: $0) }) {
            return IdentifiedProtocol(kind: .http, detail: String(decoding: method.dropLast(), as: UTF8.self))
        }
        if starts(bytes, with: bitTorrentHeader) { return IdentifiedProtocol(kind: .bitTorrent) }
        if let found = rdp(bytes, request: true) ?? smb(bytes) ?? mqtt(bytes) ?? modbus(bytes) ?? dns(bytes, query: true) {
            return found
        }
        if startsCaseless(bytes, with: "EHLO ") || startsCaseless(bytes, with: "HELO ") { return IdentifiedProtocol(kind: .smtp) }
        if startsCaseless(bytes, with: "USER ") { return IdentifiedProtocol(kind: .ftp) }
        return nil
    }


    private static func serverFirst(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        if let ssh = ssh(bytes) { return ssh }
        if starts(bytes, with: Array("HTTP/1.".utf8)) { return IdentifiedProtocol(kind: .http, detail: line(bytes, max: 12)) }
        if starts(bytes, with: bitTorrentHeader) { return IdentifiedProtocol(kind: .bitTorrent) }
        if starts(bytes, with: Array("+OK".utf8)) { return IdentifiedProtocol(kind: .pop3) }
        if starts(bytes, with: Array("* OK".utf8)) || starts(bytes, with: Array("* PREAUTH".utf8)) {
            return IdentifiedProtocol(kind: .imap)
        }
        if starts(bytes, with: Array("220".utf8)), bytes.count >= 4, bytes[bytes.startIndex + 3] == 0x20 || bytes[bytes.startIndex + 3] == 0x2D {
            let first = (line(bytes, max: 512) ?? "").uppercased()
            if first.contains("SMTP") { return IdentifiedProtocol(kind: .smtp) }
            if first.contains("FTP") { return IdentifiedProtocol(kind: .ftp) }
            if first.contains("MAIL") { return IdentifiedProtocol(kind: .smtp) }
        }
        return rdp(bytes, request: false) ?? smb(bytes) ?? dns(bytes, query: false)
    }


    private static func ssh(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        guard starts(bytes, with: Array("SSH-2.0-".utf8)) || starts(bytes, with: Array("SSH-1.99-".utf8)) else { return nil }
        return IdentifiedProtocol(kind: .ssh, detail: line(bytes, max: maximumDetail))
    }

    private static func rdp(_ bytes: ArraySlice<UInt8>, request: Bool) -> IdentifiedProtocol? {
        guard bytes.count >= 6 else { return nil }
        let s = bytes.startIndex
        let length = Int(bytes[s + 2]) << 8 | Int(bytes[s + 3])
        guard bytes[s] == 0x03, bytes[s + 1] == 0x00, length >= 7, Int(bytes[s + 4]) + 5 <= length,
              bytes[s + 5] == (request ? 0xE0 : 0xD0) else { return nil }
        return IdentifiedProtocol(kind: .rdp)
    }

    private static func smb(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        guard bytes.count >= 8, bytes[bytes.startIndex] == 0x00 else { return nil }
        let s = bytes.startIndex + 4
        guard bytes[s + 1] == 0x53, bytes[s + 2] == 0x4D, bytes[s + 3] == 0x42 else { return nil }
        switch bytes[s] {
        case 0xFF: return IdentifiedProtocol(kind: .smb, detail: "SMB1")
        case 0xFE: return IdentifiedProtocol(kind: .smb, detail: "SMB2 or later")
        default: return nil
        }
    }

    private static func mqtt(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        guard bytes.first == 0x10 else { return nil }
        var at = bytes.startIndex + 1
        var lengthBytes = 0
        while at < bytes.endIndex, lengthBytes < 4 {
            let byte = bytes[at]
            at += 1; lengthBytes += 1
            if byte & 0x80 == 0 { break }
        }
        guard lengthBytes > 0, at < bytes.endIndex, bytes[at - 1] & 0x80 == 0 else { return nil }
        let rest = bytes[at...]
        if starts(rest, with: [0x00, 0x04] + Array("MQTT".utf8)) {
            let level = rest.count > 6 ? rest[rest.startIndex + 6] : 0
            return IdentifiedProtocol(kind: .mqtt, detail: level == 5 ? "5" : level == 4 ? "3.1.1" : nil)
        }
        if starts(rest, with: [0x00, 0x06] + Array("MQIsdp".utf8)) { return IdentifiedProtocol(kind: .mqtt, detail: "3.1") }
        return nil
    }

    private static let modbusFunctions: Set<UInt8> = [1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 15, 16, 17, 20, 21, 22, 23, 24, 43]

    private static func modbus(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        guard bytes.count >= 8 else { return nil }
        let s = bytes.startIndex
        let length = Int(bytes[s + 4]) << 8 | Int(bytes[s + 5])
        guard bytes[s + 2] == 0, bytes[s + 3] == 0, (2 ... 254).contains(length), 6 + length <= bytes.count,
              modbusFunctions.contains(bytes[s + 7]) else { return nil }
        return IdentifiedProtocol(kind: .modbus)
    }

    private static func dns(_ bytes: ArraySlice<UInt8>, query: Bool) -> IdentifiedProtocol? {
        guard bytes.count >= 17 else { return nil }
        let s = bytes.startIndex
        let length = Int(bytes[s]) << 8 | Int(bytes[s + 1])
        let flags = bytes[s + 4]
        let isResponse = flags & 0x80 != 0, opcode = (flags >> 3) & 0x0F
        let questions = Int(bytes[s + 6]) << 8 | Int(bytes[s + 7])
        let answers = Int(bytes[s + 8]) << 8 | Int(bytes[s + 9])
        let authority = Int(bytes[s + 10]) << 8 | Int(bytes[s + 11])
        let firstLabel = bytes[s + 14]
        guard length >= 17, isResponse != query, opcode == 0, questions == 1, firstLabel <= 63 else { return nil }
        if query, answers != 0 || authority != 0 { return nil }
        return IdentifiedProtocol(kind: .dnsOverTCP)
    }

    private static func quic(_ bytes: ArraySlice<UInt8>) -> ApplicationProtocol? {
        guard bytes.count >= 7 else { return nil }
        let s = bytes.startIndex
        let first = bytes[s]
        guard first & 0x80 != 0 else { return nil }
        let version = UInt32(bytes[s + 1]) << 24 | UInt32(bytes[s + 2]) << 16 | UInt32(bytes[s + 3]) << 8 | UInt32(bytes[s + 4])
        let destinationLength = Int(bytes[s + 5])
        guard destinationLength <= 20, 6 + destinationLength < bytes.count else { return nil }
        switch version {
        case 0: return .quic
        case 0x0000_0001, 0x6B33_43CF: return first & 0x40 != 0 ? .quic : nil
        default: return version & 0xFFFF_FF00 == 0xFF00_0000 && first & 0x40 != 0 ? .quic : nil
        }
    }

    private static func quicDetail(_ bytes: ArraySlice<UInt8>) -> String? {
        guard quic(bytes) != nil else { return nil }
        let s = bytes.startIndex
        let version = UInt32(bytes[s + 1]) << 24 | UInt32(bytes[s + 2]) << 16 | UInt32(bytes[s + 3]) << 8 | UInt32(bytes[s + 4])
        let type = (bytes[s] >> 4) & 0x03
        switch version {
        case 0: return "version negotiation"
        case 0x0000_0001: return type == 0 ? "v1, Initial" : "v1"
        case 0x6B33_43CF: return type == 1 ? "v2, Initial" : "v2"
        default: return "draft"
        }
    }


    private static func starts(_ bytes: ArraySlice<UInt8>, with prefix: [UInt8]) -> Bool {
        bytes.count >= prefix.count && bytes.prefix(prefix.count).elementsEqual(prefix)
    }

    private static func startsCaseless(_ bytes: ArraySlice<UInt8>, with prefix: String) -> Bool {
        let wanted = Array(prefix.utf8)
        guard bytes.count >= wanted.count else { return false }
        return zip(bytes.prefix(wanted.count), wanted).allSatisfy { lower($0) == lower($1) }
    }

    private static func lower(_ byte: UInt8) -> UInt8 { (65 ... 90).contains(byte) ? byte + 32 : byte }

    private static func line(_ bytes: ArraySlice<UInt8>, max: Int) -> String? {
        let first = bytes.prefix { $0 != 0x0D && $0 != 0x0A }.prefix(max)
        let text = printable(String(decoding: first, as: UTF8.self))
        return text.isEmpty ? nil : text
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
