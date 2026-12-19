import Foundation
import Testing
@testable import ENGFCore

@Suite struct NettopDifferentialTests {
    struct Random: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state ^= state << 13; state ^= state >> 7; state ^= state << 17
            return state
        }
    }

    static func same(_ line: String) -> Bool {
        let ours = NettopParser.parse(line: line), theirs = ReferenceNettopParser.parse(line: line)
        switch (ours, theirs) {
        case (nil, nil), (.header?, .header?): return true
        case let (.process(a, b)?, .process(c, d)?): return a == c && b == d
        case let (.socket(a)?, .socket(b)?): return a == b
        default: return false
        }
    }

    @Test func everyRecordedLineReadsTheSame() {
        let lines = NettopFixture.output.split(separator: "\n").map(String.init)
        #expect(lines.count > 200)
        for line in lines { #expect(Self.same(line), "\(line)") }
        let ours = NettopParser.group(lines.compactMap(NettopParser.parse(line:)))
        #expect(ours.count > 20 && ours.contains { !$0.sockets.isEmpty })
        #expect(ours.flatMap(\.sockets).contains { $0.family == .tcp6 } && ours.flatMap(\.sockets).contains { $0.isListening })
    }

    @Test func changedLinesReadTheSame() {
        let lines = NettopFixture.output.split(separator: "\n").map(String.init)
        let pieces = [",", ".", ":", "<->", " ", "*", "%en0", "-", "+", "0", "65536", "-1", "quic6 ", "tcp4 ", "udp6 ", "é", "Listen", "interface",
                      "18446744073709551616", "2147483648"]
        var random = Random(state: 0x6a09_e667_f3bc_c908)
        for _ in 0..<40_000 {
            var bytes = Array(lines.randomElement(using: &random)!)
            for _ in 0..<Int.random(in: 1...3, using: &random) {
                let at = Int.random(in: 0...bytes.count, using: &random)
                switch Int.random(in: 0..<3, using: &random) {
                case 0: bytes.insert(contentsOf: pieces.randomElement(using: &random)!, at: at)
                case 1: if at < bytes.count { bytes.remove(at: at) }
                default: bytes = Array(bytes.prefix(at))
                }
            }
            let line = String(bytes)
            #expect(Self.same(line), "\(line.debugDescription)")
        }
    }

    @Test func theLedgerCountsFromTheFirstSampleAndClosesWithTheLastSocket() {
        var ledger = NettopLedger()
        let line = "tcp4 10.0.0.2:50000<->203.0.113.24:443,en0,Established,"
        func socket(_ bytes: String) -> SocketSample {
            guard case .socket(let s)? = NettopParser.parse(line: line + bytes) else { fatalError("not a socket") }
            return s
        }
        var (entry, isNew) = ledger.entry("a", for: socket("1000,100,"))
        #expect(isNew && entry.predatesWatching)
        ledger.attach("c1", to: &entry)
        #expect(ledger.count("a", entry, socket: socket("1000,100,"), isNew: isNew) == (0, 0))
        #expect(ledger.endSample(keeping: ["a"]).isEmpty)

        (entry, isNew) = ledger.entry("a", for: socket("1500,90,"))
        #expect(!isNew && ledger.count("a", entry, socket: socket("1500,90,"), isNew: isNew) == (500, 0))
        (entry, isNew) = ledger.entry("b", for: socket("10,10,"))
        #expect(isNew && !entry.predatesWatching)
        ledger.attach("c1", to: &entry)
        #expect(ledger.count("b", entry, socket: socket("10,10,"), isNew: isNew) == (10, 10))
        #expect(ledger.endSample(keeping: ["a", "b"]).isEmpty)
        #expect(ledger.endSample(keeping: ["b"]).isEmpty)
        #expect(ledger.endSample(keeping: []) == ["c1"])
        #expect(ledger.openConnections.isEmpty)
    }
}
