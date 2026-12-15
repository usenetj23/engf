import Foundation
import Darwin

public enum ICMPEcho {
    public static let echoRequest: UInt8 = 8
    public static let echoReply: UInt8 = 0
    public static let marker: [UInt8] = Array("eNGFping".utf8)

    public static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var index = 0
        while index + 1 < bytes.count {
            sum += UInt32(bytes[index]) << 8 | UInt32(bytes[index + 1])
            index += 2
        }
        if index < bytes.count { sum += UInt32(bytes[index]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum & 0xffff)
    }

    public static func request(identifier: UInt16, sequence: UInt16) -> [UInt8] {
        var packet: [UInt8] = [echoRequest, 0, 0, 0,
                               UInt8(identifier >> 8), UInt8(identifier & 0xff), UInt8(sequence >> 8), UInt8(sequence & 0xff)]
        packet += marker + [UInt8(identifier >> 8), UInt8(identifier & 0xff)]
        let sum = checksum(packet)
        packet[2] = UInt8(sum >> 8)
        packet[3] = UInt8(sum & 0xff)
        return packet
    }

    public static func replySequence(in datagram: [UInt8], identifier: UInt16) -> UInt16? {
        var start = 0
        if let first = datagram.first, first >> 4 == 4 {
            start = Int(first & 0x0f) * 4
        }
        guard start >= 0, datagram.count >= start + 8 + marker.count + 2 else { return nil }
        let message = Array(datagram[start...])
        let tag = 8 + marker.count
        guard message[0] == echoReply, message[1] == 0, Array(message[8..<tag]) == marker,
              UInt16(message[tag]) << 8 | UInt16(message[tag + 1]) == identifier else { return nil }
        return UInt16(message[6]) << 8 | UInt16(message[7])
    }
}
