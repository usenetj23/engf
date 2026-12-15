import Foundation
import Network

public enum SyslogFormat: String, Codable, CaseIterable, Sendable {
    case rfc3164, cef

    public var title: String { self == .cef ? "CEF" : "RFC 3164" }

    public func message(_ alert: SecurityAlert, host: String, now: Date? = nil) -> String {
        func clean(_ value: String) -> String {
            String(value.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) ? " " : Character($0) }.prefix(512))
        }
        switch self {
        case .rfc3164:
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.dateFormat = "MMM d HH:mm:ss"
            var stamp = formatter.string(from: now ?? alert.occurredAt)
            if stamp.split(separator: " ")[1].count == 1 { stamp.insert(" ", at: stamp.index(stamp.startIndex, offsetBy: 4)) }
            let name = host.map { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") ? $0 : "-" }
            let attack = alert.kind.attackTechniques.map(\.id).joined(separator: ",")
            return "<134>\(stamp) \(String(name)) eNGF: engf_id=\(clean(alert.id)) severity=\(alert.severity.rawValue) "
                + "kind=\(alert.kind.rawValue) entity=\(clean(alert.entity))\(attack.isEmpty ? "" : " attack=\(attack)") msg=\(clean(alert.message))"
        case .cef:
            func header(_ value: String) -> String {
                clean(value).replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "|", with: "\\|")
            }
            func ext(_ value: String) -> String {
                clean(value).replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "=", with: "\\=")
            }
            let attack = alert.kind.attackTechniques.map(\.id).joined(separator: ",")
            let severity = alert.severity == .critical ? 9 : alert.severity == .warning ? 6 : 3
            return "CEF:0|eNGF|eNGF|1|\(alert.kind.rawValue)|\(header(alert.kind.title))|\(severity)|"
                + "externalId=\(ext(alert.id)) dhost=\(ext(alert.entity)) rt=\(Int(alert.occurredAt.timeIntervalSince1970 * 1000)) "
                + "sproc=\(ext(alert.appNames.joined(separator: ", "))) \(attack.isEmpty ? "" : "cs1Label=MitreAttackTechniques cs1=\(attack) ")msg=\(ext(alert.message))"
        }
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
