import Foundation
import Testing
@testable import ENGFCore

private struct CaptureMaker {
    var random: SplitMix64
    var isBig = true

    init(seed: UInt64) { random = SplitMix64(seed: seed) }

    mutating func below(_ bound: Int) -> Int { random.nextInt(below: bound) }
    mutating func chance(_ percent: Int) -> Bool { below(100) < percent }
    mutating func pick<T>(_ values: [T]) -> T { values[below(values.count)] }
    mutating func noise(_ count: Int) -> [UInt8] { (0 ..< count).map { _ in UInt8(truncatingIfNeeded: random.next()) } }

    static func be16(_ value: Int) -> [UInt8] { [UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)] }
    static func be32(_ value: Int) -> [UInt8] { be16(value >> 16) + be16(value) }
    func file16(_ value: Int) -> [UInt8] { isBig ? Self.be16(value) : Self.be16(value).reversed() }
    func file32(_ value: Int) -> [UInt8] { isBig ? Self.be32(value) : Self.be32(value).reversed() }


    static func long(_ body: [UInt8]) -> [UInt8] { be16(body.count) + body }

    static func extensionBlock(_ type: Int, _ body: [UInt8]) -> [UInt8] { be16(type) + long(body) }

    mutating func clientHello() -> [UInt8] {
        let name = pick(["a.example.org", "cdn.example.net", "198.51.100.7", "B\u{FC}cher.example", ""])
        var all: [[UInt8]] = [
            Self.extensionBlock(0, Self.long((chance(20) ? [1, 0, 1, 65] : []) + [0] + Self.long(Array(name.utf8)))),
            Self.extensionBlock(10, Self.long([0x2a, 0x2a, 0, 29, 0, 23])), Self.extensionBlock(11, [2, 0, 1]),
            Self.extensionBlock(16, Self.long(pick([[2, 0x68, 0x32, 8] + Array("http/1.1".utf8), [1, 0x71], [0], [200, 1]]))),
            Self.extensionBlock(13, Self.long([4, 3, 8, 4])), Self.extensionBlock(43, [4, 3, 4, 3, 3]),
            Self.extensionBlock(51, Self.long([0x1a, 0x1a, 0, 1, 0, 0x11, 0xec, 0, 2, 9, 9])), Self.extensionBlock(0xfe0d, [0]),
            Self.extensionBlock(0x3a3a, []), Self.extensionBlock(10, [0, 99, 1]), Self.extensionBlock(16, [0, 3, 2, 0x68, 0x33]),
        ]
        all = all.filter { _ in chance(60) }
        if chance(10) { all.append([0, 10, 1]) }
        let ciphers = (0 ..< below(5)).flatMap { _ in pick([[0x13, 1], [0xc0, 0x2f], [0x0a, 0x0a], [0, 5]] as [[UInt8]]) }
        let body = Self.be16(pick([0x0303, 0x0301, 0x0300])) + [UInt8](repeating: 7, count: 32) + [UInt8](pick([[0], [3, 1, 2, 3]]))
            + Self.long(ciphers + (chance(3) ? [1] : [])) + [1, 0] + Self.long(all.flatMap { $0 })
        return [0x16, 3, 1] + Self.long([1, 0] + Self.long(body))
    }

    mutating func serverHello() -> [UInt8] {
        let extensions = chance(50) ? Self.long(Self.extensionBlock(43, pick([[3, 4], [3], [3, 4, 5]])) + Self.extensionBlock(51, [1])) : []
        let body = [3, 3] + [UInt8](repeating: 9, count: 32) + pick([[0], [2, 1, 1], [33] + noise(33)]) + Self.be16(pick([0x1301, 5, 0xc02f])) + [0] + extensions
        return [0x16, 3, 3] + Self.long([2, 0] + Self.long(body) + (chance(50) ? [11, 0, 0, 9] : []))
    }

    mutating func dns() -> [UInt8] {
        let name: [UInt8] = [3] + Array("www".utf8) + [7] + Array(pick(["example", "invalid"]).utf8) + [3] + Array("com".utf8) + [0]
        let isAnswer = chance(50), code = chance(15) ? 3 : 0
        let answer: [UInt8] = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, UInt8(below(4))]
        return Self.be16(7) + Self.be16((isAnswer ? 0x8180 : 0x0100) | code) + Self.be16(1) + Self.be16(isAnswer ? 1 : 0) + [0, 0, 0, 0]
            + name + [0, 1, 0, 1] + (isAnswer ? answer : [])
    }

    mutating func payload(_ hellos: [[UInt8]]) -> [UInt8] {
        switch below(16) {
        case 0 ... 2: return chance(70) ? pick(hellos) : clientHello()
        case 3: return serverHello()
        case 4, 5: return dns()
        case 6: return Array("\(pick(["GET", "POST", "HEAD", "BREW"])) /a\(below(3)) HTTP/1.1\r\nHost: h\(below(3)).example\r\n\r\n".utf8)
        case 7: return Array("HTTP/1.1 200 OK\r\nServer: example-\(below(9))\r\n\r\nreadable text \(below(99))".utf8)
        case 8: return Array("SSH-2.0-OpenSSH_9.9\r\n".utf8)
        case 9: return Array(pick([#"{"method":"mining.subscribe","id":1}"#, #"{"login":"x","job":{}} "job""#, #"{"login":"only"}"#]).utf8)
        case 10: return [0x17, 3, 3] + Self.long(noise(40))
        case 11: return [UInt8](repeating: 65, count: below(200))
        case 12: return []
        case 13: return [0xc3] + noise(below(90))
        default: return noise(pick([10, 30, 63, 64, 120]))
        }
    }


    mutating func transport(_ protocolNumber: Int, _ payload: [UInt8]) -> [UInt8] {
        let ports = [pick([50_000, 50_001, 443, 53]), pick([443, 80, 22, 53, 853, 25, 3333, 8000, 5353])]
        let pair = Self.be16(ports[0]) + Self.be16(ports[1]), reply = Self.be16(ports[1]) + Self.be16(ports[0])
        let both = chance(65) ? pair : reply
        switch protocolNumber {
        case 6:
            let options = below(3)
            return both + noise(8) + [UInt8((5 + options) << 4), pick([0x02, 0x12, 0x10, 0x18, 0x04, 0x18])] + noise(6 + options * 4) + payload
        case 17: return both + Self.be16(chance(80) ? payload.count + 8 : pick([0, 9, 60_000])) + [0, 0] + payload
        case 1, 58: return [pick([8, 8, 0, 13, 128, 129, 3, 135]), 0] + noise(6) + (chance(70) ? [UInt8](repeating: 3, count: 20 + below(9)) : payload)
        default: return payload
        }
    }

    mutating func packet(_ hellos: [[UInt8]]) -> [UInt8] {
        let number = pick([6, 6, 6, 6, 17, 17, 1, 2, 47, 50])
        if chance(75) {
            let body = transport(chance(5) ? 58 : number, payload(hellos)), options = chance(10) ? 4 : 0
            let total = chance(85) ? 20 + options + body.count : pick([0, 19, 30, 65_535])
            let host = [192, 168, 1, 10].map(UInt8.init), other: [UInt8] = [203, 0, 113, UInt8(below(4))]
            let sides = chance(60) ? host + other : other + host
            return [UInt8(0x45 + options / 4), 0] + Self.be16(total) + [0, 1] + Self.be16(chance(4) ? 185 : 0x4000)
                + [64, UInt8(chance(5) ? 58 : number), 0, 0] + sides + [UInt8](repeating: 1, count: options) + body
        }
        var next = number == 1 ? 58 : number, body = transport(next, payload(hellos))
        for _ in 0 ..< below(3) {
            let kind = pick([0, 43, 60, 51, 44])
            switch kind {
            case 51: body = [UInt8(next), 1] + noise(10) + body
            case 44: body = [UInt8(next), 0] + Self.be16(chance(80) ? 1 : 800) + noise(4) + body
            default: body = [UInt8(next), UInt8(below(2))] + noise(14) + body
            }
            next = kind
        }
        let a: [UInt8] = [0x20, 1, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [1]
        let b: [UInt8] = pick([[0xfe, 0x80, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2], noise(16), [UInt8](repeating: 0, count: 16)])
        return [0x60, 0, 0, 0] + Self.be16(chance(85) ? body.count : pick([0, 3, 60_000])) + [UInt8(next), 64] + (chance(50) ? a + b : b + a) + body
    }

    mutating func frame(_ link: Int, _ hellos: [[UInt8]]) -> [UInt8] {
        let packet = chance(96) ? packet(hellos) : noise(below(60))
        switch link {
        case 1:
            let tags: [UInt8] = pick([[8, 0], [8, 0], [0x81, 0, 0, 5, 8, 0], [0x88, 0xa8, 0, 1, 0x81, 0, 0, 2, 8, 0], [0x88, 0x47, 0, 1, 0, 64, 0, 2, 1, 64]])
            return [UInt8](repeating: 2, count: 12) + tags + packet
        case 0, 108: return [2, 0, 0, 0] + packet
        default: return packet
        }
    }


    mutating func classic(_ hellos: [[UInt8]], packets: Int) -> [UInt8] {
        let link = pick([101, 101, 1, 1, 0, 108, 12, 228, 113])
        var out = file32(pick([0xa1b2_c3d4, 0xa1b2_3c4d])) + file16(2) + file16(4) + file32(0) + file32(0) + file32(65_535) + file32(link)
        var time = 1_800_000_000
        for _ in 0 ..< packets {
            time += pick([0, 0, 1, 2, 90, 310, 700, -5])
            let frame = frame(link, hellos), kept = chance(90) ? frame.count : below(frame.count + 1)
            out += file32(time) + file32(below(1_000_000)) + file32(kept) + file32(chance(95) ? frame.count : below(99)) + frame.prefix(kept)
        }
        return out
    }

    func block(_ type: Int, _ body: [UInt8]) -> [UInt8] {
        let padded = body + [UInt8](repeating: 0, count: (4 - body.count % 4) % 4)
        return file32(type) + file32(padded.count + 12) + padded + file32(padded.count + 12)
    }

    mutating func sections(_ hellos: [[UInt8]], packets: Int) -> [UInt8] {
        var out: [UInt8] = [], links: [Int] = [], time = 1_800_000_000
        for index in 0 ..< packets {
            if index == 0 || chance(3) {
                isBig = chance(50)
                out += block(0x0a0d_0d0a, file32(0x1a2b_3c4d) + file16(1) + file16(0) + [UInt8](repeating: 255, count: 8))
                links = (0 ... below(3)).map { _ in pick([101, 1, 0, 228, 113]) }
                for link in links {
                    let resolution: [UInt8] = pick([[], file16(9) + file16(1) + [pick([6, 9, 0, 0x8a, 0x94, 3]), 0, 0, 0], file16(2) + file16(2) + [65, 66, 0, 0]])
                    out += block(1, file16(link) + file16(0) + file32(65_535) + resolution)
                }
            }
            time += pick([0, 1, 40, 400])
            let place = below(links.count)
            if chance(15) {
                let frame = frame(links[0], hellos)
                out += block(3, file32(chance(80) ? frame.count : frame.count + 50) + frame)
            } else {
                let frame = frame(links[place], hellos), ticks = time * 1_000_000 + below(1_000_000)
                out += block(6, file32(place) + file32(ticks >> 32) + file32(ticks & 0xffff_ffff) + file32(frame.count)
                    + file32(frame.count + (chance(10) ? 40 : 0)) + frame)
            }
            if chance(5) { out += block(pick([4, 5, 0xbad]), noise(8)) }
        }
        return out
    }

    mutating func damaged(_ bytes: [UInt8]) -> [UInt8] {
        var bytes = bytes
        switch below(4) {
        case 0: bytes = Array(bytes.prefix(below(bytes.count + 1)))
        case 1: for _ in 0 ... below(6) where !bytes.isEmpty { bytes[below(bytes.count)] = pick([0, 1, 0x7f, 0xff, UInt8(below(256))]) }
        default: break
        }
        return bytes
    }
}

@Suite("Captures and TLS hellos in the library")
struct PcapLibraryTests {
    @Test("The library reads captures as the code in Swift did, whole and damaged")
    func equalsTheReference() {
        var kinds: Set<PayloadSignalKind> = [], reasons: Set<String> = [], sessions: Set<CaptureSession.Kind> = [], labels: Set<String> = []
        var summaries: Set<String> = [], packets = 0, cuts = 0
        for seed in 1 ... 400 as ClosedRange<UInt64> {
            var maker = CaptureMaker(seed: seed)
            let hellos = (0 ..< 3).map { _ in maker.clientHello() }
            let known = hellos.prefix(2).compactMap { TlsFingerprint.clientHello($0) }.enumerated().map { index, hello in
                C2Profile(name: "Known \(index)", framework: "F", threatType: "botnet_cc", ja3: index == 0 ? hello.ja3 : nil,
                          ja4: index == 0 ? nil : hello.ja4Lite, confidence: 1, severity: "critical", source: "", provenance: "", description: "")
            }
            let index = C2Index(profiles: known), count = seed % 40 == 0 ? 2_300 : 20 + maker.below(120)
            maker.isBig = maker.chance(50)
            let whole = maker.chance(50) ? maker.classic(hellos, packets: count) : maker.sections(hellos, packets: count)
            let capture = Data([1, 2, 3] + maker.damaged(whole)).dropFirst(3)

            let texts = maker.pick([60, 0, 3]), flows = maker.pick([200, 20, 0, 2])
            let summary = PcapReader.summarize(capture, maxStrings: texts, maxFlows: flows)
            #expect(summary == ReferencePcapReader.summarize(capture, maxStrings: texts, maxFlows: flows), "seed \(seed)")

            let most = maker.pick([20_000, 20_000, 5, 0]), limit = maker.pick([400, 400, 4, 0])
            var found: [CapturePacket] = [], wanted: [CapturePacket] = []
            let stats = PcapSignals.packets(capture, maxPackets: most) { found.append($0) }
            #expect(stats == ReferencePcapSignals.packets(capture, maxPackets: most) { wanted.append($0) }, "seed \(seed)")
            #expect(found == wanted, "seed \(seed)")

            let report = PcapSignals.scan(capture, maxSignals: limit, c2Index: index)
            #expect(report == ReferencePcapSignals.scan(capture, maxSignals: limit, c2Index: index), "seed \(seed)")

            let steps = maker.pick([120, 7, 0]), talk = CaptureSessions(data: capture, buckets: steps)
            let old = ReferenceCaptureSessions(data: capture, buckets: steps)
            #expect(talk.sessions == old.sessions, "seed \(seed)")
            #expect(talk.timeline == old.timeline && talk.truncated == old.truncated, "seed \(seed)")

            kinds.formUnion(report.signals.map(\.kind)); labels.formUnion(summary.flows.map(\.transport))
            reasons.formUnion(report.signals.filter { $0.kind == .protocolMismatch }.map { String($0.detail.prefix(7)) })
            sessions.formUnion(talk.sessions.map(\.kind))
            summaries.formUnion(talk.sessions.map(\.summary).filter { ["No reply", "Reset"].contains($0) })
            packets += found.count; cuts += summary.truncated ? 1 : 0
        }
        #expect(kinds == Set(PayloadSignalKind.allCases) && sessions == Set(CaptureSession.Kind.allCases))
        #expect(labels.isSuperset(of: ["TCP", "UDP", "ICMP", "IGMP", "ESP", "IP", "IPv6", "proto 47"]))
        #expect(reasons.isSuperset(of: ["non-HTT", "non-TLS", "clearte", "non-SSH", "non-DNS", "non-SMT", "HTTP pa", "SSH ban", "DNS mes"]))
        #expect(summaries.count == 2)
        #expect(packets > 10_000)
        #expect((100 ..< 400).contains(cuts))
    }

    @Test("The ceilings on packets, conversations and listed packets are where they were")
    func ceilingsEqualTheReference() {
        let maker = CaptureMaker(seed: 1)
        var file = maker.file32(0xa1b2_c3d4) + maker.file16(2) + maker.file16(4) + maker.file32(0) + maker.file32(0) + maker.file32(65_535) + maker.file32(101)
        for index in 0 ..< 100_010 {
            let ports = CaptureMaker.be16(index < 5_500 ? 10_000 + index : 10_000) + CaptureMaker.be16(9_000)
            let packet: [UInt8] = [0x45, 0, 0, 28, 0, 0, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2] + ports + [0, 8, 0, 0]
            file += maker.file32(1_800_000_000 + index / 100) + maker.file32(0) + maker.file32(packet.count) + maker.file32(packet.count) + packet
        }
        let capture = Data(file), summary = PcapReader.summarize(capture), talk = CaptureSessions(data: capture), old = ReferenceCaptureSessions(data: capture)
        #expect(summary == ReferencePcapReader.summarize(capture) && summary.packetCount == 100_000 && summary.truncated)
        #expect(talk.sessions == old.sessions && talk.timeline == old.timeline && talk.truncated && old.truncated)
        #expect(talk.sessions.count == 5_000 && talk.sessions[0].packets.count == 2_000 && talk.sessions[0].packetCount == 14_501)
        #expect(PcapSignals.scan(capture) == ReferencePcapSignals.scan(capture))
    }

    @Test("Single payloads are judged as before")
    func payloadsEqualTheReference() {
        var maker = CaptureMaker(seed: 99)
        let ports: [UInt16] = [0, 80, 443, 853, 22, 53, 21, 25, 110, 143, 587, 8080, 9_000]
        var clients = 0, servers = 0
        for _ in 0 ..< 20_000 {
            let hellos = [maker.clientHello(), maker.serverHello()]
            let bytes = maker.damaged(maker.payload(hellos)), payload = ([9, 9] + bytes)[2...]
            let client = TlsFingerprint.clientHello(payload), server = TlsServerHello.parse(payload)
            #expect(client == ReferenceTls.clientHello(payload))
            #expect(server == ReferenceTls.serverHello(payload))
            clients += client == nil ? 0 : 1; servers += server == nil ? 0 : 1
            let port = maker.pick(ports), from = maker.chance(30) ? nil : maker.pick(ports), transport = maker.pick(["TCP", "udp", "ICMP"])
            #expect(PcapSignals.protocolMismatchReason(transport: transport, port: port, srcPort: from, head: payload)
                == ReferencePcapSignals.protocolMismatchReason(transport: transport, port: port, srcPort: from, head: payload))
            #expect(PcapSignals.stratumMarker(in: payload) == ReferencePcapSignals.stratumMarker(in: payload))
            #expect(PcapSignals.looksLikeDNS(payload) == ReferencePcapSignals.looksLikeDNS(payload))
            #expect(abs(PcapSignals.shannonEntropy(payload) - ReferencePcapSignals.shannonEntropy(payload)) < 1e-9)
        }
        #expect(clients > 1_000 && servers > 500)
        for value in 0 ... 0x1ffff where TlsFingerprint.isGREASE(value) != ReferenceTls.isGREASE(value) { Issue.record("GREASE \(value)") }
    }
}
