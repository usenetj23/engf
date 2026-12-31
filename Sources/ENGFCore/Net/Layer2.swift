import Foundation

public enum Layer2 {
    private static func number(_ bytes: ArraySlice<UInt8>) -> Int { bytes.reduce(0) { $0 << 8 | Int($1) } }

    public static let identifyRequest: [UInt8] = {
        let frame: [UInt8] = [0x01, 0x0e, 0xcf, 0, 0, 0] + [0, 0, 0, 0, 0, 0] + [0x88, 0x92, 0xfe, 0xfe, 5, 0, 0x65, 0x4e, 0x47, 0x46,
                                                                                  0, 1, 0, 4, 0xff, 0xff, 0, 0]
        return frame + [UInt8](repeating: 0, count: max(0, 60 - frame.count))
    }()

    public static func discoveryRequest(from source: [UInt8]) -> [UInt8] {
        var header: [UInt8] = [0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0] + source + [255, 255, 255, 255]
        var sum = stride(from: 0, to: header.count, by: 2).reduce(0) { $0 + number(header[$1..<($1 + 2)]) }
        while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
        header[10] = UInt8((~sum >> 8) & 0xff); header[11] = UInt8(~sum & 0xff)
        let port = [UInt8(LanProbes.mndpPort >> 8), UInt8(LanProbes.mndpPort & 0xff)]
        let udp: [UInt8] = port + port + [0, 12, 0, 0] + LanProbes.mndpQuery
        let frame = [UInt8](repeating: 0xff, count: 6) + [UInt8](repeating: 0, count: 6) + [0x08, 0x00] + header + udp
        return frame + [UInt8](repeating: 0, count: max(0, 60 - frame.count))
    }
}
