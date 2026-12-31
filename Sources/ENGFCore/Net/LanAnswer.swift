import ENGFRust

enum LanAnswer: UInt8 {
    case netBIOS, snmp, ssdp, http, ssh, modbus, etherNetIP, mndp, frame, frames, echoReply, arpTable, ndpTable
    case bonjourRecord, serviceType, serviceTypes, text

    func read<T>(_ bytes: [UInt8], about: String = "", _ make: (inout WireReader) -> T?) -> T? {
        var about = about
        let read = about.withUTF8 { about in
            bytes.withUnsafeBufferPointer { bytes in
                WireReader.filled(room: 512) {
                    engf_lan_read(rawValue, bytes.baseAddress, bytes.count, about.baseAddress, about.count, $0, $1)
                }
            }
        }
        guard !read.isEmpty else { return nil }
        var reader = WireReader(read)
        return make(&reader)
    }

    func finding(_ bytes: [UInt8], about: String = "") -> LanFinding? { read(bytes, about: about) { LanFinding(&$0) } }

    func finding(_ bytes: [UInt8], from ip: String) -> LanFinding? {
        finding(bytes).map { LanFinding(ip: ip, mac: $0.mac, source: $0.source, about: $0.about) }
    }
}

extension LanFinding {
    private static let sources: [LanDeviceSource] = [.netbios, .snmp, .ssdp, .service, .modbus, .enip, .mndp, .lldp, .cdp, .dcp, .mdns]

    init?(_ reader: inout WireReader) {
        guard let source = reader.number(UInt8.self), Self.sources.indices.contains(Int(source)), let kind = reader.number(UInt8.self),
              let ip = reader.optionalText(), let mac = reader.optionalText(), let name = reader.optionalText(),
              let vendor = reader.optionalText(), let model = reader.optionalText(), let os = reader.optionalText() else { return nil }
        self.init(ip: ip, mac: mac, source: Self.sources[Int(source)])
        about.name = name
        about.vendor = vendor
        about.kind = LanDescription.kind(kind)
        about.model = model
        about.os = self.source == .enip ? os.map { stored("Firmware \($0)") } : os
    }
}

extension LanDescription {
    fileprivate static func kind(_ number: UInt8) -> String? {
        switch number {
        case 1: stored("Router")
        case 2: stored("Access point")
        case 3: stored("Switch##device")
        case 4: stored("Phone")
        case 5: stored("Modbus device")
        case 6: stored("EtherNet/IP device")
        case 7: "PROFINET"
        case 8: stored("PROFINET IO controller")
        case 9: stored("PROFINET IO device")
        case 10: "Mac"
        case 11: "Apple TV"
        case 12: "HomePod"
        case 13: "iPhone"
        case 14: "iPad"
        case 15: BonjourServiceKind.printer.kindHint
        case 16: BonjourServiceKind.scanner.kindHint
        case 17: BonjourServiceKind.airplayTV.kindHint
        case 18: BonjourServiceKind.homeKitHome.kindHint
        case 19: BonjourServiceKind.castDevice.kindHint
        case 20: BonjourServiceKind.spotifyConnect.kindHint
        case 21: BonjourServiceKind.fileShare.kindHint
        case 22: BonjourServiceKind.remoteDesktop.kindHint
        case 23: BonjourServiceKind.camera.kindHint
        default: nil
        }
    }
}
