import Foundation
import Testing
@testable import ENGFCore

@Suite("LAN probes") struct LanProbeTests {
    static func field(_ type: UInt8, _ value: String) -> [UInt8] { [0, type, 0, UInt8(value.utf8.count)] + Array(value.utf8) }

    @Test func readsAMikroTikAnnouncement() {
        let packet: [UInt8] = [0, 0, 0, 0] + Self.field(5, "gate") + Self.field(7, "7.16") + Self.field(8, "MikroTik") + Self.field(12, "RB5009")
        #expect(LanAnswer.mndp.finding(packet)?.about
            == LanDescription(name: "gate", vendor: "MikroTik", kind: "Router", model: "RB5009", os: "RouterOS 7.16"))
        #expect(LanAnswer.mndp.finding(LanProbes.mndpQuery) == nil)
    }

    @Test func readsTheSystemFromBanners() {
        #expect(LanAnswer.ssh.finding(Array("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n".utf8))?.about
            == LanDescription(model: "OpenSSH_9.6p1", os: "Ubuntu"))
        #expect(LanAnswer.http.finding(Array("HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n\r\n".utf8))?.about.model == "nginx/1.25")
        #expect(LanAnswer.ssh.finding(Array("220 ftp".utf8)) == nil)
    }

    @Test func readsTheDescriptionFromAnSNMPAnswer() {
        let answer: [UInt8] = [0x30, 0x20, 0x06, 0x08, 0x2b, 6, 1, 2, 1, 1, 1, 0, 0x04, 0x05] + Array("Linux".utf8)
        #expect(LanAnswer.snmp.finding(answer)?.about.os == "Linux")
        #expect(LanAnswer.snmp.finding(Array(answer.dropLast())) == nil)
    }

    @Test func readsAnLLDPFrame() {
        func tlv(_ type: UInt8, _ value: [UInt8]) -> [UInt8] { [type << 1, UInt8(value.count)] + value }
        let frame: [UInt8] = [1, 0x80, 0xc2, 0, 0, 0x0e, 0x3c, 0x84, 0x6a, 1, 2, 3, 0x88, 0xcc]
            + tlv(5, Array("sw1".utf8)) + tlv(7, [0, 4, 0, 4]) + tlv(8, [5, 1, 10, 0, 0, 2, 2, 0, 0, 0, 1, 0]) + [0, 0]
        #expect(LanAnswer.frame.finding(frame) == LanFinding(ip: "10.0.0.2", mac: "3C:84:6A:01:02:03", source: .lldp,
                                                           about: LanDescription(name: "sw1", kind: "Switch")))
    }

    @Test func readsAPROFINETIdentifyAnswer() {
        func block(_ option: UInt8, _ sub: UInt8, _ value: [UInt8]) -> [UInt8] {
            [option, sub, 0, UInt8(value.count + 2), 0, 0] + value + (value.count % 2 == 1 ? [0] : [])
        }
        let blocks = block(2, 2, Array("plc-1".utf8)) + block(2, 4, [2, 0]) + block(1, 2, [10, 0, 0, 5, 255, 255, 255, 0, 10, 0, 0, 1])
        let frame: [UInt8] = [UInt8](repeating: 1, count: 12) + [0x88, 0x92, 0xfe, 0xff, 5, 1, 0, 0, 0, 0, 0, 0, 0, UInt8(blocks.count)] + blocks
        let found = LanAnswer.frame.finding(frame)
        #expect(found?.ip == "10.0.0.5" && found?.about.name == "plc-1" && found?.about.kind == "PROFINET IO controller")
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
        let found = LanAnswer.frame.finding(Self.frame(source: [0, 0, 0, 0], payload: payload))
        #expect(found?.ip == nil && found?.mac == "3C:84:6A:01:02:03" && found?.about.name == "gate")
        #expect(LanAnswer.frame.finding(Self.frame(source: [10, 0, 0, 1], payload: payload))?.ip == "10.0.0.1")
    }

    @Test func theQuestionHasAValidHeaderAndIsNotAnAnswer() {
        let frame = Layer2.discoveryRequest(from: [10, 0, 0, 9])
        var sum = stride(from: 14, to: 34, by: 2).reduce(0) { $0 + Int(frame[$1]) << 8 + Int(frame[$1 + 1]) }
        while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
        #expect(sum == 0xffff && frame.count == 60 && LanAnswer.frame.finding(frame) == nil)
    }
}
