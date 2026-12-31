import Darwin
import Foundation
import Testing
@testable import ENGFCore

@Suite struct AddressDifferentialTests {
    static func systemBytes(_ text: String) -> [UInt8]? {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        var v4 = in_addr()
        if inet_pton(AF_INET, trimmed, &v4) == 1 { return withUnsafeBytes(of: &v4) { Array($0) } }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, trimmed, &v6) == 1 else { return nil }
        let raw = withUnsafeBytes(of: &v6) { Array($0) }
        return raw[0..<10].allSatisfy { $0 == 0 } && raw[10] == 0xff && raw[11] == 0xff ? Array(raw[12...]) : raw
    }

    static func systemText(_ bytes: [UInt8]) -> String {
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if bytes.count == 4 {
            var address = in_addr()
            withUnsafeMutableBytes(of: &address) { $0.copyBytes(from: bytes) }
            inet_ntop(AF_INET, &address, &buffer, socklen_t(buffer.count))
        } else {
            var address = in6_addr()
            withUnsafeMutableBytes(of: &address) { $0.copyBytes(from: bytes) }
            inet_ntop(AF_INET6, &address, &buffer, socklen_t(buffer.count))
        }
        return String(decoding: buffer.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
    }

    struct Random: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state ^= state << 13; state ^= state >> 7; state ^= state << 17
            return state
        }
    }

    @Test func readsAndWritesTextsAsTheSystemDid() {
        let alphabet = Array("0123456789abcdefABCDEFx:::...  \t\u{a0}")
        let pieces = ["::", "ffff:", "1.2.3.4", "255.", "0000", "fe80", "::ffff:", "00012", "1:2:3:4:5:6:7:8", "/"]
        var random = Random(state: 0x5851_f42d_4c95_7f2d)
        for _ in 0..<60_000 {
            var text = ""
            for _ in 0..<Int.random(in: 0..<20, using: &random) {
                if Int.random(in: 0..<4, using: &random) == 0 { text += pieces.randomElement(using: &random)! }
                else { text.append(alphabet.randomElement(using: &random)!) }
            }
            let expected = Self.systemBytes(text)
            let address = IPAddress(text)
            #expect(address?.bytes == expected, "\(text.debugDescription)")
            if let address, let expected { #expect(address.description == Self.systemText(expected)) }
        }
    }

    @Test func classifiesAsBefore() throws {
        let cases: [(String, local: Bool, link: Bool, loop: Bool, multi: Bool, broad: Bool)] = [
            ("10.1.2.3", true, false, false, false, false), ("172.16.0.1", true, false, false, false, false),
            ("172.32.0.1", false, false, false, false, false), ("192.168.0.1", true, false, false, false, false),
            ("169.254.3.4", true, true, false, false, false), ("127.0.0.53", true, false, true, false, false),
            ("224.0.0.251", false, false, false, true, false), ("255.255.255.255", false, false, false, false, true),
            ("8.8.8.8", false, false, false, false, false), ("::1", true, false, true, false, false),
            ("fd12::1", true, false, false, false, false), ("fe80::1", true, true, false, false, false),
            ("febf::1", true, true, false, false, false), ("fec0::1", false, false, false, false, false),
            ("ff02::fb", false, false, false, true, false), ("2001:db8::1", false, false, false, false, false),
        ]
        for c in cases {
            let a = try #require(IPAddress(c.0))
            #expect([a.isLocal, a.isLinkLocal, a.isLoopback, a.isMulticast, a.isBroadcast] == [c.local, c.link, c.loop, c.multi, c.broad], "\(c.0)")
            #expect(a.isLocalNetwork == (c.local || c.multi || c.broad))
        }
    }

    @Test func rangesAsBefore() throws {
        let range = try #require(CIDR("10.0.0.5/8"))
        #expect(range.description == "10.0.0.0/8" && range.prefixLength == 8)
        #expect(range.contains(IPAddress("10.9.9.9")!) && !range.contains(IPAddress("11.0.0.0")!))
        #expect(range.contains(IPAddress("::ffff:a00:1")!))
        #expect(!range.contains(IPAddress("::a00:1")!))
        #expect(CIDR("2001:db8::1/127")?.description == "2001:db8::/127")
        #expect(CIDR("fe80::1")?.isSingleAddress == true)
        #expect(CIDR("1.2.3.4/+24")?.prefixLength == 24)
        #expect(CIDR(" 1.2.3.4/24")?.description == "1.2.3.0/24")
        for bad in ["1.2.3.4/33", "1.2.3.4/", "1.2.3.4/x", "1.2.3.4/8/8", "::/129", "/8", "1.2.3.4/ 8", "1.2.3.4/-1"] {
            #expect(CIDR(bad) == nil, "\(bad)")
        }
        #expect(CIDR("10.0.0.0/7")?.isAcceptableLocalRange == false && CIDR("10.0.0.0/8")?.isAcceptableLocalRange == true)
        #expect(CIDR("fd00::/15")?.isAcceptableLocalRange == false && CIDR("fd00::/16")?.isAcceptableLocalRange == true)
    }

    @Test func aZoneIsNotPartOfTheAddress() {
        #expect(IPAddress("fe80::1%en0")?.description == "fe80::1")
        #expect(IPAddress("fe80::1%lo0") == IPAddress("fe80::1"))
        #expect(IPAddress("fe80::1%en0%x") == nil)
        #expect(IPAddress("1.2.3.4%en0") == nil)
    }

    @Test func hostNames() {
        #expect(DomainName.isValid("Example.COM."))
        #expect(DomainName.isValid("_dmarc.a-b.example"))
        #expect(!DomainName.isValid("a..b"))
        #expect(!DomainName.isValid("-a.b"))
        #expect(!DomainName.isValid(String(repeating: "a", count: 64) + ".com"))
        #expect(!DomainName.isValid("bad name.com"))
        #expect(DomainName.matches(host: "a.b.Slack.com.", domain: "slack.com"))
        #expect(!DomainName.matches(host: "notslack.com", domain: "slack.com"))
    }
}
