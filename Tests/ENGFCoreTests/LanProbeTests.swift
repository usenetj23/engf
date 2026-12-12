import Foundation
import Testing
@testable import ENGFCore

@Suite("LAN probes") struct LanProbeTests {
    static func field(_ type: UInt8, _ value: String) -> [UInt8] { [0, type, 0, UInt8(value.utf8.count)] + Array(value.utf8) }

    @Test func readsAMikroTikAnnouncement() {
        let packet: [UInt8] = [0, 0, 0, 0] + Self.field(5, "gate") + Self.field(7, "7.16") + Self.field(8, "MikroTik") + Self.field(12, "RB5009")
        #expect(LanProbes.mndp(packet)?.about
            == LanDescription(name: "gate", vendor: "MikroTik", kind: "Router", model: "RB5009", os: "RouterOS 7.16"))
        #expect(LanProbes.mndp(LanProbes.mndpQuery) == nil)
    }

    @Test func readsTheSystemFromBanners() {
        #expect(LanProbes.ssh(Array("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n".utf8))
            == LanDescription(model: "OpenSSH_9.6p1", os: "Ubuntu"))
        #expect(LanProbes.server(Array("HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n\r\n".utf8)) == "nginx/1.25")
        #expect(LanProbes.ssh(Array("220 ftp".utf8)) == nil)
    }

    @Test func readsTheDescriptionFromAnSNMPAnswer() {
        let answer: [UInt8] = [0x30, 0x20, 0x06, 0x08, 0x2b, 6, 1, 2, 1, 1, 1, 0, 0x04, 0x05] + Array("Linux".utf8)
        #expect(LanProbes.snmpDescription(answer) == "Linux")
        #expect(LanProbes.snmpDescription(Array(answer.dropLast())) == nil)
    }

    @Test func readsAnLLDPFrame() {
        func tlv(_ type: UInt8, _ value: [UInt8]) -> [UInt8] { [type << 1, UInt8(value.count)] + value }
        let frame: [UInt8] = [1, 0x80, 0xc2, 0, 0, 0x0e, 0x3c, 0x84, 0x6a, 1, 2, 3, 0x88, 0xcc]
            + tlv(5, Array("sw1".utf8)) + tlv(7, [0, 4, 0, 4]) + tlv(8, [5, 1, 10, 0, 0, 2, 2, 0, 0, 0, 1, 0]) + [0, 0]
        #expect(Layer2.finding(frame: frame) == LanFinding(ip: "10.0.0.2", mac: "3C:84:6A:01:02:03", source: .lldp,
                                                           about: LanDescription(name: "sw1", kind: "Switch")))
    }

    @Test func readsAPROFINETIdentifyAnswer() {
        func block(_ option: UInt8, _ sub: UInt8, _ value: [UInt8]) -> [UInt8] {
            [option, sub, 0, UInt8(value.count + 2), 0, 0] + value + (value.count % 2 == 1 ? [0] : [])
        }
        let blocks = block(2, 2, Array("plc-1".utf8)) + block(2, 4, [2, 0]) + block(1, 2, [10, 0, 0, 5, 255, 255, 255, 0, 10, 0, 0, 1])
        let frame: [UInt8] = [UInt8](repeating: 1, count: 12) + [0x88, 0x92, 0xfe, 0xff, 5, 1, 0, 0, 0, 0, 0, 0, 0, UInt8(blocks.count)] + blocks
        let found = Layer2.finding(frame: frame)
        #expect(found?.ip == "10.0.0.5" && found?.about.name == "plc-1" && found?.about.kind == "PROFINET IO controller")
    }

    @Test func randomBytesNeverCrashAParser() {
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<2000 {
            var bytes = (0..<Int.random(in: 0...120, using: &generator)).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
            if bytes.count > 24, Bool.random() {
                let types: [[UInt8]] = [[0x88, 0xcc], [0x88, 0x92], [0, 60]]
                bytes.replaceSubrange(12..<14, with: types.randomElement()!)
                if bytes[12] == 0x88, bytes[13] == 0x92 { bytes.replaceSubrange(14..<18, with: [0xfe, 0xff, 5, 1]) }
                if bytes[12] == 0, bytes.count > 30 { bytes.replaceSubrange(14..<22, with: [0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0]) }
            }
            _ = Layer2.finding(frame: bytes); _ = Layer2.frames(bytes); _ = LanProbes.netBIOS(bytes); _ = LanProbes.snmpDescription(bytes)
            _ = LanProbes.mndp(bytes); _ = LanProbes.modbus(bytes); _ = LanProbes.identity(bytes); _ = LanProbes.ssh(bytes)
        }
    }
}

@Suite("MikroTik discovery frames") struct LanDiscoveryFrameTests {
    static func frame(source: [UInt8], payload: [UInt8]) -> [UInt8] {
        let ip: [UInt8] = [0x45, 0, 0, UInt8(28 + payload.count), 0, 0, 0, 0, 64, 17, 0, 0] + source + [255, 255, 255, 255]
        let udp: [UInt8] = [0x16, 0x2e, 0x16, 0x2e, 0, UInt8(8 + payload.count), 0, 0] + payload
        return [UInt8](repeating: 0xff, count: 6) + [0x3c, 0x84, 0x6a, 1, 2, 3, 0x08, 0x00] + ip + udp
    }

    @Test func readsAnAnnouncementAlsoFromARouterWithoutAnAddress() {
        let payload: [UInt8] = [0, 0, 0, 0] + LanProbeTests.field(5, "gate")
        let found = Layer2.finding(frame: Self.frame(source: [0, 0, 0, 0], payload: payload))
        #expect(found?.ip == nil && found?.mac == "3C:84:6A:01:02:03" && found?.about.name == "gate")
        #expect(Layer2.finding(frame: Self.frame(source: [10, 0, 0, 1], payload: payload))?.ip == "10.0.0.1")
    }

    @Test func theQuestionHasAValidHeaderAndIsNotAnAnswer() {
        let frame = Layer2.discoveryRequest(from: [10, 0, 0, 9])
        var sum = stride(from: 14, to: 34, by: 2).reduce(0) { $0 + Int(frame[$1]) << 8 + Int(frame[$1 + 1]) }
        while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
        #expect(sum == 0xffff && frame.count == 60 && Layer2.finding(frame: frame) == nil)
    }
}
