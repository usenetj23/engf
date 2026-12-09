import Foundation

public enum PcapWriter {
    public static let globalHeaderSize = 24
    public static let recordHeaderSize = 16
    public static let magic: UInt32 = 0xa1b2_c3d4
    public static let versionMajor: UInt16 = 2
    public static let versionMinor: UInt16 = 4
    public static let linkTypeRawIP: UInt32 = 101

    struct Packet {
        let timestamp: Date
        let bytes: [UInt8]
    }


    public static func data(connections: [Connection], linkType: UInt32 = linkTypeRawIP) -> Data {
        let packets = connections.flatMap { packets(for: $0) }
        let ordered = packets.enumerated()
            .sorted { ($0.element.timestamp, $0.offset) < ($1.element.timestamp, $1.offset) }
            .map(\.element)

        var out: [UInt8] = []
        out.reserveCapacity(globalHeaderSize + ordered.count * (recordHeaderSize + 60))
        appendBE(magic, to: &out)
        appendBE(versionMajor, to: &out)
        appendBE(versionMinor, to: &out)
        appendBE(UInt32(0), to: &out)
        appendBE(UInt32(0), to: &out)
        appendBE(UInt32(262_144), to: &out)
        appendBE(linkType, to: &out)
        for packet in ordered {
            let (seconds, microseconds) = timeComponents(of: packet.timestamp)
            appendBE(seconds, to: &out)
            appendBE(microseconds, to: &out)
            appendBE(UInt32(packet.bytes.count), to: &out)
            appendBE(UInt32(packet.bytes.count), to: &out)
            out.append(contentsOf: packet.bytes)
        }
        return Data(out)
    }

    public static func write(connections: [Connection], to url: URL, linkType: UInt32 = linkTypeRawIP) throws {
        try data(connections: connections, linkType: linkType).write(to: url, options: .atomic)
    }


    static func packets(for connection: Connection) -> [Packet] {
        guard let remote = IPAddress(connection.endpoint.ip) else { return [] }
        let bytes = headerBytes(for: connection, remote: remote)
        var events = [Packet(timestamp: connection.firstSeen, bytes: bytes)]
        if connection.lastSeen.timeIntervalSince(connection.firstSeen) >= 1e-6 {
            events.append(Packet(timestamp: connection.lastSeen, bytes: bytes))
        }
        return events
    }

    static func headerBytes(for connection: Connection, remote: IPAddress) -> [UInt8] {
        let remotePort = connection.endpoint.port
        let localPort: UInt16 = 0
        let outgoing = connection.direction == .outgoing
        let sourcePort = outgoing ? localPort : remotePort
        let destinationPort = outgoing ? remotePort : localPort

        let layer4: [UInt8]
        let protocolNumber: UInt8
        switch connection.endpoint.transport.wireProtocol {
        case .tcp, .quic:
            protocolNumber = 6
            layer4 = tcpHeader(sourcePort: sourcePort, destinationPort: destinationPort)
        case .udp:
            protocolNumber = 17
            layer4 = udpHeader(sourcePort: sourcePort, destinationPort: destinationPort)
        case .icmp:
            protocolNumber = remote.isIPv4 ? 1 : 58
            layer4 = []
        }

        var out: [UInt8] = []
        if remote.isIPv4 {
            let local: [UInt8] = [127, 0, 0, 1]
            let source = outgoing ? local : remote.bytes
            let destination = outgoing ? remote.bytes : local
            out.append(0x45)
            out.append(0x00)
            appendBE(UInt16(20 + layer4.count), to: &out)
            appendBE(UInt16(0), to: &out)
            appendBE(UInt16(0x4000), to: &out)
            out.append(64)
            out.append(protocolNumber)
            appendBE(UInt16(0), to: &out)
            out.append(contentsOf: source)
            out.append(contentsOf: destination)
            let checksum = internetChecksum(out[0 ..< 20])
            out[10] = UInt8(checksum >> 8)
            out[11] = UInt8(checksum & 0xff)
        } else {
            let local: [UInt8] = [UInt8](repeating: 0, count: 15) + [1]
            let source = outgoing ? local : remote.bytes
            let destination = outgoing ? remote.bytes : local
            out.append(0x60)
            out.append(contentsOf: [0, 0, 0])
            appendBE(UInt16(layer4.count), to: &out)
            out.append(protocolNumber)
            out.append(64)
            out.append(contentsOf: source)
            out.append(contentsOf: destination)
        }
        out.append(contentsOf: layer4)
        return out
    }

    private static func tcpHeader(sourcePort: UInt16, destinationPort: UInt16) -> [UInt8] {
        var out: [UInt8] = []
        appendBE(sourcePort, to: &out)
        appendBE(destinationPort, to: &out)
        appendBE(UInt32(0), to: &out)
        appendBE(UInt32(0), to: &out)
        out.append(0x50)
        out.append(0x00)
        appendBE(UInt16(0), to: &out)
        appendBE(UInt16(0), to: &out)
        appendBE(UInt16(0), to: &out)
        return out
    }

    private static func udpHeader(sourcePort: UInt16, destinationPort: UInt16) -> [UInt8] {
        var out: [UInt8] = []
        appendBE(sourcePort, to: &out)
        appendBE(destinationPort, to: &out)
        appendBE(UInt16(8), to: &out)
        appendBE(UInt16(0), to: &out)
        return out
    }


    static func timeComponents(of date: Date) -> (seconds: UInt32, microseconds: UInt32) {
        let value = date.timeIntervalSince1970
        guard value.isFinite, value >= 0 else { return (0, 0) }
        var seconds = floor(value)
        var micros = ((value - seconds) * 1_000_000).rounded()
        if micros >= 1_000_000 { micros -= 1_000_000; seconds += 1 }
        guard seconds < Double(UInt32.max) else { return (UInt32.max, 0) }
        return (UInt32(seconds), UInt32(micros))
    }

    static func internetChecksum(_ header: ArraySlice<UInt8>) -> UInt16 {
        var sum: UInt32 = 0
        var index = header.startIndex
        while index + 1 < header.endIndex {
            let word = UInt16(header[index]) << 8 | UInt16(header[index + 1])
            sum += UInt32(word)
            index += 2
        }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum & 0xffff)
    }

    private static func appendBE(_ value: UInt16, to out: inout [UInt8]) {
        out.append(UInt8(value >> 8))
        out.append(UInt8(value & 0xff))
    }

    private static func appendBE(_ value: UInt32, to out: inout [UInt8]) {
        out.append(UInt8(value >> 24))
        out.append(UInt8((value >> 16) & 0xff))
        out.append(UInt8((value >> 8) & 0xff))
        out.append(UInt8(value & 0xff))
    }
}
