import Foundation

public struct DNSQuery: Sendable, Hashable {
    public var id: UInt16
    public var name: String
}

public struct DNSAnswer: Sendable, Hashable {
    public var id: UInt16
    public var name: String
    public var addresses: [String]
}

public enum DNSMessage {
    public static func query(in data: Data) -> DNSQuery? { DNSWire.query(in: data) }

    static func query(in packet: DNSPacket) -> DNSQuery? {
        guard packet.isQuery, packet.opcode == 0, packet.questions.count == 1, let name = packet.question?.name,
              DomainName.isValid(name), DomainName.normalize(name) == name else { return nil }
        return DNSQuery(id: packet.id, name: name)
    }

    public static func answers(in data: Data) -> DNSAnswer? { DNSWire.answers(in: data) }

    public static func aliases(in data: Data) -> [String] { DNSWire.aliases(in: data) }
}
