import Foundation
import Network

public enum SyslogFormat: String, Codable, CaseIterable, Sendable {
    case rfc3164, cef

    public var title: String { self == .cef ? "CEF" : "RFC 3164" }

    public func message(_ alert: SecurityAlert, host: String, now: Date? = nil) -> String {
        let clean = { Self.clean($0, limit: 512) }
        switch self {
        case .rfc3164:
            let attack = alert.kind.attackTechniques.map(\.id).joined(separator: ",")
            return "<134>\(Self.header(now ?? alert.occurredAt, host: host)) eNGF: engf_id=\(clean(alert.id)) severity=\(alert.severity.rawValue) "
                + "kind=\(alert.kind.rawValue) entity=\(clean(alert.entity))\(attack.isEmpty ? "" : " attack=\(attack)") msg=\(clean(alert.message))"
        case .cef:
            let header = { Self.cefHeader(clean($0)) }
            let ext = { Self.cefExtension(clean($0)) }
            let attack = alert.kind.attackTechniques.map(\.id).joined(separator: ",")
            let severity = alert.severity == .critical ? 9 : alert.severity == .warning ? 6 : 3
            return "CEF:0|eNGF|eNGF|1|\(alert.kind.rawValue)|\(header(alert.kind.title))|\(severity)|"
                + "externalId=\(ext(alert.id)) dhost=\(ext(alert.entity)) rt=\(Int(alert.occurredAt.timeIntervalSince1970 * 1000)) "
                + "sproc=\(ext(alert.appNames.joined(separator: ", "))) \(attack.isEmpty ? "" : "cs1Label=MitreAttackTechniques cs1=\(attack) ")msg=\(ext(alert.message))"
        }
    }

    public func message(_ record: AuditLog.Record, host: String) -> String {
        let detail = Self.clean(record.detail, limit: 2048)
        switch self {
        case .rfc3164:
            let event = Self.clean(record.event, limit: 128).replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
            return "<134>\(Self.header(record.time, host: host)) eNGF: engf_audit=\(record.sequence) time=\(Int(record.time.timeIntervalSince1970)) "
                + "prev=\(Self.hex(record.previous)) hash=\(Self.hex(record.hash)) event=\"\(event)\" detail=\(detail)"
        case .cef:
            return "CEF:0|eNGF|eNGF|1|audit|\(Self.cefHeader(Self.clean(record.event, limit: 128)))|3|"
                + "cn1Label=AuditSequence cn1=\(record.sequence) cs1Label=PreviousHash cs1=\(Self.hex(record.previous)) "
                + "cs2Label=Hash cs2=\(Self.hex(record.hash)) rt=\(Int(record.time.timeIntervalSince1970 * 1000)) msg=\(Self.cefExtension(detail))"
        }
    }

    private static func clean(_ value: String, limit: Int) -> String {
        String(value.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) ? " " : Character($0) }.prefix(limit))
    }

    private static func hex(_ value: String) -> String { String(value.filter(\.isHexDigit).prefix(64)) }

    private static func cefHeader(_ value: String) -> String {
        value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "|", with: "\\|")
    }

    private static func cefExtension(_ value: String) -> String {
        value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "=", with: "\\=")
    }

    private static func header(_ date: Date, host: String) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "MMM d HH:mm:ss"
        var stamp = formatter.string(from: date)
        if stamp.split(separator: " ")[1].count == 1 { stamp.insert(" ", at: stamp.index(stamp.startIndex, offsetBy: 4)) }
        let name = host.map { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") ? $0 : "-" }
        return "\(stamp) \(String(name))"
    }
}

public struct SyslogTarget: Sendable, Equatable {
    public var host: String
    public var port: UInt16
    public var transport: SyslogTransport
    public var pin: Data?

    public init?(_ text: String, transport: SyslogTransport = .udp, pin: String = "") {
        let parts = text.trimmingCharacters(in: .whitespaces).split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard parts.count <= 2, let host = parts.first, IPAddress(host) != nil || DomainName.isValid(host) else { return nil }
        let port = parts.count == 2 ? UInt16(parts[1]) : transport.defaultPort
        guard let port, port != 0 else { return nil }
        var pinned: Data?
        if transport == .tls, !pin.trimmingCharacters(in: .whitespaces).isEmpty {
            guard let parsed = SyslogPin.parse(pin) else { return nil }
            pinned = parsed
        }
        self.host = host; self.port = port; self.transport = transport; self.pin = pinned
    }

    public func sendUDP(_ messages: [String]) {
        guard let port = NWEndpoint.Port(rawValue: port) else { return }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: .udp)
        connection.start(queue: .global(qos: .utility))
        for (index, message) in messages.enumerated() {
            let isLast = index == messages.count - 1
            connection.send(content: Data(message.utf8), completion: .contentProcessed { _ in
                if isLast { connection.cancel() }
            })
        }
    }
}
