import Foundation

public struct LanFinding: Sendable, Codable, Hashable {
    public var ip: String?
    public var mac: String?
    public var source: LanDeviceSource
    public var about: LanDescription

    public init(ip: String?, mac: String? = nil, source: LanDeviceSource, about: LanDescription = LanDescription()) {
        self.ip = ip
        self.mac = mac
        self.source = source
        self.about = about
    }
}

public enum LanProbes {

    public static func echoRequest(sequence: UInt16) -> [UInt8] {
        ICMPEcho.request(identifier: 0x654e, sequence: sequence, isMarked: false)
    }


    public static let netBIOSQuery: [UInt8] = [0x65, 0x4e, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32, 0x43, 0x4b]
        + [UInt8](repeating: 0x41, count: 30) + [0, 0, 0x21, 0, 1]


    public static let snmpQuery: [UInt8] = [0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06] + Array("public".utf8)
        + [0xa0, 0x1c, 0x02, 0x04, 0x65, 0x4e, 0x47, 0x46, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c,
           0x06, 0x08] + sysDescrOID + [0x05, 0x00]
    private static let sysDescrOID: [UInt8] = [0x2b, 6, 1, 2, 1, 1, 1, 0]


    public static let ssdpQuery = Array("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n".utf8)
    public static let httpQuery = Array("HEAD / HTTP/1.0\r\n\r\n".utf8)


    public static let modbusQuery: [UInt8] = [0x65, 0x4e, 0, 0, 0, 5, 1, 0x2b, 0x0e, 0x01, 0x00]

    public static let identityQuery: [UInt8] = [0x63] + [UInt8](repeating: 0, count: 23)


    public static let mndpPort: UInt16 = 5678
    public static let mndpQuery: [UInt8] = [0, 0, 0, 0]
}
