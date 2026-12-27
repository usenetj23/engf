import Foundation
import Testing
@testable import ENGFCore

@Suite("DNS messages in Rust") struct DNSWireTests {
    private struct Generator {
        var random = RuleIndexFixture.Seeded(state: 53)
        private var isLong = false

        private static let labels: [[UInt8]] = [
            "www", "WwW", "example", "Example", "com", "a", "-a", "a-", "x_y", " ", " a", "a ", "\t", "\u{212A}", "ΑΣ", "İ", "café", "\u{200B}b",
            "\u{FEFF}", "e\u{301}", "\r\n", "\0",
        ].map { Array($0.utf8) } + [[0x80], [0xF0, 0x9F, 0x98], [0xED, 0xA0, 0x80, 0x61], [0x61, 0x2E, 0x62], [0x2E],
                                    Array(repeating: 0x61, count: 63), Array(repeating: 0xFF, count: 63), Array(repeating: 0xFF, count: 20)]

        mutating func pick(_ count: Int) -> Int { random.pick(count) }

        private mutating func name(_ message: [UInt8], _ starts: inout [Int]) -> [UInt8] {
            starts.append(message.count)
            var out: [UInt8] = []
            let isUsual = isLong || pick(4) > 0
            for _ in 0..<(!isLong && pick(60) == 0 ? 120 + pick(12) : pick(5)) {
                let label = out.count > 20 ? [0x61] : Self.labels[pick(isUsual ? 6 : Self.labels.count)]
                out += [UInt8(label.count)] + label
            }
            guard pick(2) == 0 else { return out + [0] }
            let target = !isLong && pick(8) == 0 ? pick(message.count + 8) : starts[pick(starts.count)]
            return out + [0xC0 | UInt8(target >> 8 & 0x3F), UInt8(target & 0xFF)]
        }

        private mutating func record(_ message: [UInt8], _ starts: inout [Int]) -> [UInt8] {
            let type: UInt8 = [1, 1, 28, 28, 5, 6, 16, 41][pick(8)]
            var data = (0..<(type == 1 ? 4 : type == 28 ? 16 : pick(30))).map { _ in UInt8(pick(256)) }
            if type == 28 {
                if pick(3) == 0 { data.replaceSubrange(0..<12, with: [UInt8](repeating: 0, count: 10) + [0xFF, 0xFF]) }
                if pick(3) == 0 { data.replaceSubrange(4..<12, with: [UInt8](repeating: 0, count: 8)) }
            }
            if pick(10) == 0 { data.append(0) }
            let ttl: [UInt8] = pick(4) == 0 ? [0xFF, 1, 2, 3] : [0, 0, UInt8(pick(3)), UInt8(pick(256))]
            return name(message, &starts) + [0, type, 0, pick(8) == 0 ? 3 : 1] + ttl + [0, UInt8(data.count)] + data
        }

        mutating func message() -> [UInt8] {
            isLong = pick(20) == 0
            let isReply = isLong || pick(3) > 0
            var counts = [pick(8) == 0 ? pick(4) : 1, 0, 0, 0]
            if isReply { counts = [counts[0], pick(isLong ? 120 : 4), pick(3), pick(2)] }
            let second: UInt8 = [0, 0, 0, 2, 8, 0x78][pick(6)]
            var out: [UInt8] = [UInt8(pick(256)), UInt8(pick(256)), (isReply ? 0x80 : 0) | 1 | second, isReply ? [0x80, 0x83, 0x80, 5][pick(4)] : 0]
                + counts.flatMap { [0, UInt8($0)] }
            var starts: [Int] = []
            for _ in 0..<counts[0] { out += name(out, &starts) + [0, [1, 28, 65][pick(3)], 0, 1] }
            for _ in 0..<counts[1...].reduce(0, +) { out += record(out, &starts) }
            switch pick(6) {
            case 0: out = Array(out.prefix(pick(out.count + 1)))
            case 1, 2: for _ in 0...pick(3) { out[pick(out.count)] = UInt8(pick(256)) }
            case 3 where pick(3) == 0: out += (0...pick(4)).map { _ in UInt8(pick(256)) }
            default: break
            }
            return out
        }
    }

    private func fields(id: UInt16, flags: UInt16, _ questions: [DNSQuestion], _ records: [DNSResourceRecord]) -> [[UInt8]] {
        let numbers = { (values: [UInt32]) in values.flatMap { v in (0..<4).map { UInt8(truncatingIfNeeded: v >> ($0 * 8)) } } }
        return [numbers([UInt32(id), UInt32(flags), UInt32(questions.count)])]
            + questions.flatMap { [Array($0.name.utf8), Array($0.wireName.utf8), numbers([UInt32($0.type.rawValue), UInt32($0.classCode.rawValue)])] }
            + records.flatMap { [Array($0.name.utf8), numbers([UInt32($0.type.rawValue), UInt32($0.classCode.rawValue), $0.ttl]), $0.data] }
    }

    @Test func readsAndWritesEveryMessageAsBefore() throws {
        var generator = Generator()
        var errors: [String: Int] = [:], seen: [String: Int] = [:]
        func count(_ what: String, _ happened: Bool) { if happened { seen[what, default: 0] += 1 } }
        var before: [UInt8] = []
        for _ in 0..<40_000 {
            let bytes = generator.message()
            let expected = Result { try ReferenceDNS.parse(bytes) }, packet = Result { try DNSPacket.parse(bytes) }
            switch (expected, packet) {
            case (.failure(let old), .failure(let new)):
                #expect(old as? DNSPacketError == new as? DNSPacketError, "\(bytes)")
                errors[String("\(old as? DNSPacketError ?? .noQuestion)".prefix(16)), default: 0] += 1
            case (.success(let old), .success(let new)):
                #expect(fields(id: old.id, flags: old.flags, old.questions, old.records) == fields(id: new.id, flags: new.flags, new.questions, new.records), "\(bytes)")
                #expect(old.bytes() == new.bytes(), "\(bytes)")
                let reply = ReferenceDNS.Packet(id: old.id, flags: (old.flags & 0x7800) | 0x8003 | (old.flags & 0x0100 != 0 ? 0x0180 : 0),
                                                questions: old.questions, records: [])
                #expect(try DNSResponseBuilder.nxdomain(to: new).bytes() == reply.bytes(), "\(bytes)")
                count("parsed", true); count("many entries", new.questions.count + new.records.count > 16)
            default:
                Issue.record("\(expected) and \(packet): \(bytes)")
            }
            let query = DNSMessage.query(in: Data(bytes)), answer = DNSMessage.answers(in: Data(bytes))
            #expect(query == ReferenceDNSMessage.query(in: Data(bytes)), "\(bytes)")
            #expect(answer == ReferenceDNSMessage.answers(in: Data(bytes)), "\(bytes)")
            count("query", query != nil); count("answer", answer != nil); count("many addresses", (answer?.addresses.count ?? 0) > 32)

            let summary = DNSResponseWire.summary(bytes), reference = ReferenceDNSResponseWire.summary(bytes)
            #expect(summary?.rcode == reference?.rcode && summary?.answerCount == reference?.answerCount && summary?.ttlOffsets == reference?.ttlOffsets
                    && summary?.minimumAnswerTTL == reference?.minimumAnswerTTL && summary?.negativeTTL == reference?.negativeTTL, "\(bytes)")
            count("summary", summary != nil); count("negative", summary?.negativeTTL != nil)
            if let offsets = summary?.ttlOffsets {
                var new = bytes, old = bytes
                let elapsed = UInt32(generator.pick(400)), remaining = UInt32(1 + generator.pick(600))
                DNSResponseWire.age(&new, ttlOffsets: offsets, elapsed: elapsed, remaining: remaining)
                ReferenceDNSResponseWire.age(&old, offsets, elapsed: elapsed, remaining: remaining)
                #expect(new == old, "\(bytes)")
            }
            var other = generator.pick(2) == 0 ? bytes : before
            if !other.isEmpty, generator.pick(2) == 0 { other[generator.pick(other.count)] ^= 0x20 }
            let matches = DNSResponseWire.answers(bytes, query: other)
            #expect(matches == ReferenceDNSResponseWire.answers(bytes, query: other), "\(bytes) \(other)")
            count("matches", matches); count("other", !matches)
            before = bytes
        }
        #expect(errors.count >= 11, "\(errors)")
        for what in ["parsed", "many entries", "query", "answer", "many addresses", "summary", "negative", "matches", "other"] {
            #expect((seen[what] ?? 0) > 20, "\(what): \(seen)")
        }
    }

    @Test func limitsHold() throws {
        let name = [UInt8](repeating: 63, count: 1) + [UInt8](repeating: 0x61, count: 63)
        var bytes: [UInt8] = [0, 1, 1, 0, 0x27, 0x10, 0, 0, 0, 0, 0, 0] + name + name + name + [0, 0, 1, 0, 1]
        for _ in 1..<10_000 { bytes += [0xC0, 12, 0, 1, 0, 1] }
        #expect(throws: DNSPacketError.tooManyQuestions(seen: 10_000)) { try DNSPacket.parse(bytes) }
        #expect(throws: DNSPacketError.tooManyQuestions(seen: 10_000)) { try ReferenceDNS.parse(bytes) }

        let cap = ReferenceDNS.maxQuestions
        var capped: [UInt8] = [0, 1, 1, 0, UInt8(cap >> 8), UInt8(cap & 0xFF), 0, 0, 0, 0, 0, 0] + name + name + name + [0, 0, 1, 0, 1]
        for _ in 1..<cap { capped += [0xC0, 12, 0, 1, 0, 1] }
        let packet = try DNSPacket.parse(capped)
        #expect(packet.questions.count == cap && packet.questions.allSatisfy { $0.name.utf8.count == 191 })
        #expect(packet.bytes() == (try ReferenceDNS.parse(capped)).bytes())
        let big = Array(repeating: DNSResourceRecord(name: "a", type: .a, ttl: 7, data: [UInt8](repeating: 1, count: 60_000)), count: 2)
        let tooBig = Result { try DNSPacket(id: 1, flags: 0x8000, questions: [], records: big) }.failure
        #expect({ if case .oversized = tooBig { return true } else { return false } }(), "\(String(describing: tooBig))")

        let names = ["", "a", "A.b", "a.", ".", "a..b", String(repeating: "a", count: 64), String(repeating: "a.", count: 126) + "a",
                     String(repeating: "a.", count: 127), String(repeating: "é", count: 127), "é.example"]
        for name in names {
            for size in [0, 4, 65_535, 65_536] {
                let questions = [DNSQuestion(name: name, type: .a)], records = [DNSResourceRecord(name: name, type: .a, ttl: 7, data: [UInt8](repeating: 1, count: size))]
                let old = Result { try ReferenceDNS.Packet(id: 1, flags: 2, questions: questions, records: records).check() }
                let new = Result { _ = try DNSPacket(id: 1, flags: 2, questions: questions, records: records) }
                #expect(old.failure == new.failure, "\(name) \(size)")
            }
        }
    }
}

extension Result where Failure == any Error {
    fileprivate var failure: DNSPacketError? { if case .failure(let error) = self { error as? DNSPacketError } else { nil } }
}
