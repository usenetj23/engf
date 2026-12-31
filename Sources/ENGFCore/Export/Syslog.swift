import Foundation
import Network

public enum SyslogFormat: String, Codable, CaseIterable, Sendable {
    case rfc3164, cef

    public var title: String { self == .cef ? "CEF" : "RFC 3164" }

    public func message(_ alert: SecurityAlert, host: String, now: Date? = nil) -> String {
        Tool.findingLine.read({ origin(&$0, now ?? alert.occurredAt, host); $0.finding(alert) }, { $0.text() }) ?? ""
    }

    public func message(_ record: AuditLog.Record, host: String) -> String {
        Tool.auditLine.read({ w in
            origin(&w, record.time, host)
            w.number(Int64(record.sequence))
            w.number(Int64(record.time.timeIntervalSince1970 * 1000))
            for text in [record.event, record.detail, record.previous, record.hash] { w.exactText(text) }
        }, { $0.text() }) ?? ""
    }

    private func origin(_ wire: inout RuleWire, _ date: Date, _ host: String) {
        wire.flag(self == .cef)
        if self == .cef {
            wire.exactText("")
        } else {
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.dateFormat = "MMM d HH:mm:ss"
            wire.exactText(formatter.string(from: date))
        }
        wire.exactText(host)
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
