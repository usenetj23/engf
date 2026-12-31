import Foundation
import Testing
@testable import ENGFCore

private final class SentPeers {
    private let flows = OpenFlows<Int, Int>()

    func recordSent(pid: Int32, ip: String, port: UInt16, at now: Date) {
        let id = UUID()
        flows.judge(id)
        _ = flows.open(id, 0, peer: .init(pid: pid, ip: ip, port: port), now: 0, date: now, clock: 0)
        flows.drop(id)
    }

    func isReply(pid: Int32, from ip: String, port: UInt16, at now: Date) -> Bool { flows.isReply(.init(pid: pid, ip: ip, port: port), at: now) }
}

@Suite("Recent UDP peers") struct RecentUDPPeersTests {
    static let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    @Test func aDatagramFromAServerTheProcessSentToIsAReply() {
        let peers = SentPeers()
        peers.recordSent(pid: 42, ip: "2404:6800:4005:806::200e", port: 443, at: Self.t0)
        #expect(peers.isReply(pid: 42, from: "2404:6800:4005:806::200e", port: 443, at: Self.t0))
        #expect(peers.isReply(pid: 42, from: "2404:6800:4005:806:0:0:0:200e", port: 443, at: Self.t0.addingTimeInterval(60)),
                "the same address in another spelling")
    }

    @Test func anEchoReplyAnswersThePingTheProcessSent() {
        let peers = SentPeers()
        peers.recordSent(pid: 7, ip: "10.87.200.151", port: 0, at: Self.t0)
        #expect(peers.isReply(pid: 7, from: "10.87.200.151", port: 0, at: Self.t0.addingTimeInterval(2)))
        #expect(!peers.isReply(pid: 7, from: "10.87.200.152", port: 0, at: Self.t0))
        #expect(!peers.isReply(pid: 8, from: "10.87.200.151", port: 0, at: Self.t0))
    }

    @Test func otherProcessesPortsAndAddressesAreNotReplies() {
        let peers = SentPeers()
        peers.recordSent(pid: 42, ip: "162.159.197.2", port: 443, at: Self.t0)
        #expect(!peers.isReply(pid: 43, from: "162.159.197.2", port: 443, at: Self.t0))
        #expect(!peers.isReply(pid: 42, from: "162.159.197.2", port: 4500, at: Self.t0))
        #expect(!peers.isReply(pid: 42, from: "162.159.197.3", port: 443, at: Self.t0))
        #expect(!peers.isReply(pid: 42, from: "not an address", port: 443, at: Self.t0))
    }

    @Test func repliesExpireAfterTheLifetimeUnlessTrafficContinues() {
        let peers = SentPeers()
        peers.recordSent(pid: 42, ip: "162.159.197.2", port: 443, at: Self.t0)
        #expect(peers.isReply(pid: 42, from: "162.159.197.2", port: 443, at: Self.t0.addingTimeInterval(300)))
        #expect(!peers.isReply(pid: 42, from: "162.159.197.2", port: 443, at: Self.t0.addingTimeInterval(301)))
        peers.recordSent(pid: 42, ip: "162.159.197.2", port: 443, at: Self.t0.addingTimeInterval(250))
        #expect(peers.isReply(pid: 42, from: "162.159.197.2", port: 443, at: Self.t0.addingTimeInterval(500)))
    }
}

@Suite struct RecentUDPPeersDifferentialTests {
    struct Random: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state ^= state << 13; state ^= state >> 7; state ^= state << 17
            return state
        }
    }

    @Test(arguments: [UInt64(0xdead_beef_1234_5678), 0x0bad_cafe_8765_4321])
    func answersAsBefore(seed: UInt64) {
        var random = Random(state: seed)
        let addresses = (0..<20).map { "10.0.0.\($0)" } + ["::ffff:10.0.0.1", "2001:db8::1", "2001:db8:0::1", "nonsense"]
        let ours = SentPeers()
        var theirs = ReferenceUDPPeers(lifetime: 300, capacity: 8_192)
        var now = Date(timeIntervalSinceReferenceDate: 700_000_000)
        for step in 0..<30_000 {
            now.addTimeInterval(Double(Int.random(in: 1...40_000, using: &random)) / 1_000)
            let pid = Int32.random(in: 1...3, using: &random), ip = addresses.randomElement(using: &random)!
            let port = UInt16.random(in: 442...444, using: &random)
            switch Int.random(in: 0..<10, using: &random) {
            case 0..<5:
                ours.recordSent(pid: pid, ip: ip, port: port, at: now)
                theirs.recordSent(pid: pid, ip: ip, port: port, at: now)
            default:
                #expect(ours.isReply(pid: pid, from: ip, port: port, at: now) == theirs.isReply(pid: pid, from: ip, port: port, at: now), "step \(step)")
            }
        }
    }
}
