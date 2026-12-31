import Foundation

public enum PcapWriter {
    public static let linkTypeRawIP: UInt32 = 101

    public static func data(connections: [Connection], linkType: UInt32 = linkTypeRawIP) -> Data {
        Data(Tool.capture.bytes(room: 24 + connections.count * 152) { w in
            w.number(linkType)
            w.list(connections) { w, connection in
                w.exactText(connection.endpoint.ip)
                w.number(connection.endpoint.port)
                w.flag(connection.direction == .outgoing)
                switch connection.endpoint.transport.wireProtocol {
                case .tcp, .quic: w.byte(6)
                case .udp: w.byte(17)
                case .icmp: w.byte(1)
                }
                w.time(connection.firstSeen)
                w.time(connection.lastSeen)
            }
        })
    }

    public static func write(connections: [Connection], to url: URL, linkType: UInt32 = linkTypeRawIP) throws {
        try data(connections: connections, linkType: linkType).write(to: url, options: .atomic)
    }
}
