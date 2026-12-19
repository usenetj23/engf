import Foundation
import Testing
@testable import ENGFCore

@Suite("What the filter does with first bytes, in Rust")
struct InspectionCoreTests {
    private typealias Seeded = RuleIndexFixture.Seeded

    @Test("Protocols, patterns and packet rules answer as before")
    func sameAsBefore() throws {
        var random = Seeded(state: 20_261_217)
        for _ in 0 ..< 60_000 { identify(traffic(&random), &random) }
        for _ in 0 ..< 20_000 { try pattern(&random) }
        var loaded = 0, matched = 0
        for _ in 0 ..< 1_500 {
            let counts = rules(&random)
            loaded += counts.loaded; matched += counts.matched
        }
        #expect(loaded > 5_000 && matched > 5_000, "\(loaded) \(matched)")
        for line in odd { compare(line) }
        let moving = "alert tcp any any -> any any (content:\"a\"; content:\"b\"; distance:0; within:1;)"
        let (now, before) = try #require(compare(moving))
        for count in 4_090 ... 4_100 {
            let payload = [UInt8](repeating: 0x61, count: count) + [0x62]
            let found = now.rules[0].matches(.init(transport: "tcp", srcIP: "", dstIP: "", srcPort: 1, dstPort: 2, payload: payload))
            #expect(found == before.rules[0].matches(.init(transport: "tcp", srcIP: "", dstIP: "", srcPort: 1, dstPort: 2, payload: payload)), "\(count)")
            #expect(found == (count <= 4_096))
        }
    }


    private let starts: [[UInt8]] = [
        TlsFingerprintTests.hello13, [0x16, 3, 0, 0, 4, 2, 0, 0, 0], [0x16, 3, 3, 0x40, 1], [0x16, 3, 5, 0, 1, 1], [0x16, 3, 1, 0, 0],
        [UInt8]("GET / HTTP/1.1\r\nUser-Agent: curl/8\r\n\r\n".utf8), [UInt8]("TRACE * HTTP/1.1\r\n".utf8), [UInt8]("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8),
        [UInt8]("HTTP/1.1 404 Not Found\r\n".utf8), [UInt8]("\u{13}BitTorrent protocol".utf8), [UInt8]("+OK ready\r\n".utf8),
        [UInt8]("* OK IMAP4\r\n".utf8), [UInt8]("* PREAUTH hi".utf8), [UInt8]("220 ftp.example ESMTP\r\n".utf8), [UInt8]("220-Pure-fTPd\r\nSMTP".utf8),
        [UInt8]("220 mail ready\r\n".utf8), [UInt8]("220 \r\n".utf8), [UInt8]("SSH-2.0-OpenSSH_9.6 \u{1b}[1m\u{e9}\r\n".utf8),
        [UInt8]("SSH-1.99-x".utf8) + [UInt8](repeating: 0x61, count: 90), [UInt8]("ehlo me\r\n".utf8), [UInt8]("HELO me".utf8), [UInt8]("user x\r\n".utf8),
        [3, 0, 0, 19, 14, 0xE0, 0, 0], [3, 0, 0, 19, 14, 0xD0, 0, 0], [0, 0, 0, 80, 0xFF, 0x53, 0x4D, 0x42], [0, 0, 0, 80, 0xFE, 0x53, 0x4D, 0x42],
        [0x10, 12, 0, 4, 0x4D, 0x51, 0x54, 0x54, 4, 2], [0x10, 0x8C, 1, 0, 4, 0x4D, 0x51, 0x54, 0x54, 5], [0x10, 12, 0, 4, 0x4D, 0x51, 0x54, 0x54],
        [0x10, 0x80, 0x80, 0x80, 0x80, 0, 4, 0x4D, 0x51, 0x54, 0x54], [0x10, 12, 0, 6] + [UInt8]("MQIsdp".utf8),
        [0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1], [0, 1, 0, 0, 0, 6, 1, 43, 0, 0, 0, 1], [0, 1, 0, 0, 0, 2, 1, 9],
        [0, 29, 1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 0x77, 0x77, 0x77], [0, 45, 1, 2, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 3, 0x77, 0x77, 0x77],
        [0xC0, 0, 0, 0, 1, 1, 9, 9], [0xE0, 0, 0, 0, 1, 1, 9, 9], [0xD0, 0x6B, 0x33, 0x43, 0xCF, 0, 9], [0xC0, 0x6B, 0x33, 0x43, 0xCF, 0, 9],
        [0x80, 0, 0, 0, 0, 0, 9], [0xC0, 0xFF, 0, 0, 29, 0, 9], [0x80, 0, 0, 0, 1, 0, 9], [0xC0, 0, 0, 0, 1, 21] + [UInt8](repeating: 1, count: 30),
    ]

    private func traffic(_ random: inout Seeded) -> [UInt8] {
        var bytes = random.pick(12) == 0 ? (0 ..< random.pick(40)).map { _ in UInt8(random.pick(256)) } : starts[random.pick(starts.count)]
        if random.pick(3) == 0 { bytes = Array(bytes.prefix(random.pick(bytes.count + 1))) }
        for _ in 0 ..< (random.pick(2) == 0 ? random.pick(4) : 0) where !bytes.isEmpty {
            bytes[random.pick(min(bytes.count, 20))] = [0, 1, 3, 0x0A, 0x20, 0x7F, 0x80, 0xFF, UInt8(random.pick(256))][random.pick(9)]
        }
        if random.pick(6) == 0 { bytes += (0 ..< random.pick(2_100)).map { _ in UInt8(random.pick(256)) } }
        return bytes
    }

    private func identify(_ bytes: [UInt8], _ random: inout Seeded) {
        let outbound = random.pick(2) == 0, datagram = random.pick(4) == 0, incoming = random.pick(4) == 0
        let limit = [2_048, 2_048, 16_389, 40, 5, 0, -1][random.pick(7)]
        let now = ProtocolIdentifier.identify(bytes, outbound: outbound, datagram: datagram, limit: limit, incoming: incoming)
        let before = ReferenceProtocolIdentifier.identify(bytes, outbound: outbound, datagram: datagram, limit: limit, incoming: incoming)
        #expect(now == before, "\(bytes.prefix(40)) outbound \(outbound) datagram \(datagram) incoming \(incoming) limit \(limit)")
    }

    private func pattern(_ random: inout Seeded) throws {
        let length = random.pick(8) == 0 ? 64 : 1 + random.pick(4)
        var tokens = (0 ..< length).map { _ in ["??", "00", "01", "02"][random.pick(4)] }
        tokens[random.pick(length)] = "01"
        let room = BytePattern.window - length
        let offset = random.pick(5) == 0 ? room - random.pick(3) : random.pick(12)
        let end = random.pick(2) == 0 ? nil : min(room, offset + random.pick(random.pick(4) == 0 ? 2_048 : 12))
        let pattern = try #require(try BytePattern.parse(hex: tokens.joined(), offset: offset, offsetEnd: end, direction: .outbound).compiled)
        let data = (0 ..< random.pick(random.pick(4) == 0 ? 2_300 : 40)).map { _ in UInt8(random.pick(3)) }
        #expect(pattern.matches(data) == pattern.referenceMatches(data), "\(tokens) \(offset) \(String(describing: end)) \(data.count)")
    }


    private func rules(_ random: inout Seeded) -> (loaded: Int, matched: Int) {
        let text = (0 ..< 1 + random.pick(30)).map { _ in line(&random) }.joined(separator: ["\n", "\r\n", "\u{2028}"][random.pick(3)])
        guard let (now, before) = compare(text) else { return (0, 0) }
        var matched = 0
        let order = before.rules.filter { $0.action == "pass" } + before.rules.filter { $0.action != "pass" }
        for _ in 0 ..< 12 {
            let transport = ["TCP", "tcp", "UDP", "ICMP", "ICMPv6", "gre"][random.pick(6)]
            let addresses = ["10.1.2.3", "203.0.113.9", "fe80::1", "2001:db8::5", "::ffff:10.1.2.3", "", "255.255.255.255"]
            let from = addresses[random.pick(7)], to = addresses[random.pick(7)]
            let ports = [UInt16(0), 53, 80, 8_005, 65_535], sourcePort = ports[random.pick(5)], port = ports[random.pick(5)]
            let payload = (0 ..< random.pick(40)).map { _ in [UInt8]("aAbBcC:;\" |\\".utf8)[random.pick(12)] }
            let type = random.pick(2) == 0 ? UInt8(random.pick(3)) : nil, code = random.pick(2) == 0 ? UInt8(random.pick(3)) : nil
            let way: Bool? = [nil, true, false][random.pick(3)]
            let state: Bool? = [nil, true, false][random.pick(3)]
            let subject = PacketRule.Subject(transport: transport, srcIP: from, dstIP: to, srcPort: sourcePort, dstPort: port, payload: payload, icmpType: type,
                                             icmpCode: code, flowDirection: way.map { $0 ? .toServer : .toClient },
                                             flowState: state.map { $0 ? .established : .notEstablished }, prefilter: random.pick(2) == 0)
            let old = ReferencePacketRule.Subject(transport: transport, srcIP: from, dstIP: to, srcPort: sourcePort, dstPort: port, payload: payload, icmpType: type,
                                                  icmpCode: code, flowDirection: way.map { $0 ? .toServer : .toClient },
                                                  flowState: state.map { $0 ? .established : .notEstablished })
            for (rule, reference) in zip(now.rules, before.rules) {
                #expect(rule.matches(subject) == reference.matches(old), "\(text)\n\(transport) \(from) \(to) \(sourcePort) \(port) \(payload)")
            }
            var all = order.filter { $0.matches(old) }
            matched += all.count
            if let first = all.first, first.action == "pass" { all = [] }
            #expect(now.matching(subject).map(\.message) == all.map(\.message))
            var sids = Set<Int>()
            #expect(now.matching(subject, distinct: true, limit: 3).map(\.message) == all.filter { sids.insert($0.sid).inserted }.prefix(3).map(\.message))
        }
        return (now.rules.count, matched)
    }

    @discardableResult
    private func compare(_ text: String) -> (PacketRuleSet, ReferencePacketRuleSet)? {
        let now = PacketRuleSet(text: text), before = ReferencePacketRuleSet(text: text)
        #expect(now.skipped.map { "\($0.line) \($0.reason)" } == before.skipped.map { "\($0.line) \($0.reason)" }, "\(text.debugDescription)")
        guard now.rules.count == before.rules.count else { Issue.record("\(text.debugDescription)"); return nil }
        for (rule, old) in zip(now.rules, before.rules) {
            #expect(Array(rule.message.utf8) == Array(old.message.utf8) && Array(rule.classtype.utf8) == Array(old.classtype.utf8))
            #expect((rule.action, rule.sid, rule.priority, rule.ignoresFlow, rule.isICMP) == (old.action, old.sid, old.priority, old.ignoresFlow, old.transport == "icmp"))
            #expect(rule.flowDirection.map { $0 == .toServer } == old.flowDirection.map { $0 == .toServer })
            #expect(rule.flowState.map { $0 == .established } == old.flowState.map { $0 == .established })
        }
        return (now, before)
    }

    private func line(_ random: inout Seeded) -> String {
        func one(_ values: [String]) -> String { values[random.pick(values.count)] }
        let common = random.pick(3) > 0
        let addresses = common ? ["any", "any", "any", "$HOME_NET", "$EXTERNAL_NET", "10.0.0.0/8"]
            : ["!$HOME_NET", "!$EXTERNAL_NET", "[10.1.2.3, !203.0.113.0/24]", "![10.0.0.0/8,!fe80::/10]", "::/0", "!any", "[]", "::ffff:10.1.2.3/32", "10.0.0.0/33",
               "[any,[1.1.1.1]]", "fe80::1%en0", "10.1.2", "1.2.3.4/+8", "host", "010.1.2.3", "!", "[!!10.1.2.3]"]
        let ports = common ? ["any", "any", "any", "80", "[53,80,8000:8010]", "!53"]
            : ["1:", ":80", ":", "!8000:", "[!80, 53]", "![80,!53]", "9:8", "65536", "+80", "-0", "1:2:3", "$HTTP", "any:", "080", "[ ]"]
        var text = "\(one(["alert", "alert", "alert", "drop", "reject", "pass"])) \(one(["tcp", "tcp", "udp", "icmp", "ip"])) "
        text += "\(one(addresses)) \(one(ports)) \(one(["->", "->", "<>"])) \(one(addresses)) \(one(ports)) (msg:\"m\(random.pick(1_000))\"; sid:\(random.pick(9)); "
        for _ in 0 ..< random.pick(4) {
            text += "content:" + one(["\"a\"", "\"b\"", "\"AB\"", "!\"c\"", "\"|61 62|\"", "\"c|3A|\"", "!\"|3b|\"", "\"\\\"\"", "\"b\\;\"", "\"\\\\\""]) + "; "
            for _ in 0 ..< random.pick(3) {
                let n = random.pick(12)
                text += one(["nocase; ", "offset:\(n); ", "depth:\(n); ", "distance:\(n - 4); ", "within:\(n); "])
            }
        }
        if random.pick(5) == 0 {
            text += one(["dsize:>4; ", "dsize:<20; ", "dsize:3<>30; ", "dsize:7; ", "itype:1; ", "icode:+2; ", "flow:established,To_Server; ", "flow:from_server; ", "flow:not_established; ", "flow:established,not_established; ",
                         "flow:to_client,only_stream; ", "flow:only_stream; flow:established; ", "flow:to_server; flow:not_established; ",
                         "priority:1; ", "classtype: odd one ; ", "rev:x; ", "flow:stateless; "])
        }
        text += ")"
        if random.pick(4) == 0 {
            var characters = Array(text.unicodeScalars)
            for _ in 0 ... random.pick(3) {
                let at = random.pick(characters.count)
                switch random.pick(3) {
                case 0: characters.remove(at: at)
                case 1: characters.insert(characters[random.pick(characters.count)], at: at)
                default: characters.insert(contentsOf: one(["\u{301}", "\u{37e}", "\u{a0}", "\u{200b}", "\u{600}", "é", "🇵🇱", "\u{0}", "\t", "\\", "\"", "|", ";", "[", "\u{200d}", "("]).unicodeScalars, at: at)
                }
            }
            text = String(String.UnicodeScalarView(characters))
        }
        return text
    }

    private var odd: [String] {
        ["", "(", ")", "()", "a(b)", ")(", "# x", "#\u{301} x", "\u{200b}# x", "alert tcp any any -> any any ()", "alert tcp any any -> any any (;;)",
         "log tcp any any -> any any ()", "alert http any any -> any any ()", "alert tcp any any <- any any ()", "alert tcp any any any any any ()"]
            + ["sid:99999999999999999999;", "sid:+7;", "sid:-0;", "sid: 7;", "sid;", "msg:a\\;b;", "msg:\";", "msg:\"a\\\\\\\"b\";", "msg:\"\";", "msg:\"é;\u{301};\";",
               "nocase;", "offset:1;", "flow:to_server,from_server;", "flow:to_server,from_client;", "flow:,;", "content:a;", "content:\";", "content:!\"\";",
               "content:\"|6|\";", "content:\"|6g|\";", "content:\"|61\";", "content:\"|6 1|\";", "content:\"|６1|\";", "content:\"\\|\"; content:\"é\"; nocase;", "content: ! \"a\";",
               "dsize:1<>2;", "dsize:1<>3;", "dsize:<>5;", "dsize:<0;", "dsize:>65535;", "dsize:1<>3<>5;", "dsize:>;", "dsize:;", "dsize:>\u{301}5;", "itype:256;", "itype:-1;", "icode:x;",
               "pcre:\"/a/\";", "http_uri;", ":x;", " : ;", "content:\"a\"; within:65536;", "content:\"a\"; distance:-65536;", "content:\"a\"; depth:;"]
            .map { "alert tcp any any -> any any (\($0))" }
    }
}
