import Foundation
import Testing
@testable import ENGFCore

@Suite("Server names read from TLS") struct ServerNameSnifferTests {
    typealias F = Fx

    static func hello(_ name: String) -> [UInt8] {
        func prefixed(_ bytes: [UInt8], _ width: Int) -> [UInt8] {
            (0..<width).map { UInt8(truncatingIfNeeded: bytes.count >> (8 * (width - 1 - $0))) } + bytes
        }
        let entry: [UInt8] = [0] + prefixed(Array(name.utf8), 2)
        let serverName: [UInt8] = [0, 0] + prefixed(prefixed(entry, 2), 2)
        let body: [UInt8] = [3, 3] + [UInt8](repeating: 7, count: 32) + [0] + prefixed([0x13, 0x01], 2) + prefixed([0], 1) + prefixed(serverName, 2)
        return [0x16, 3, 1] + prefixed([1] + prefixed(body, 3), 2)
    }

    @Test func readsTheName() { #expect(ServerNameSniffer.read(Self.hello("Ads.Example.com")) == .name("ads.example.com")) }

    @Test func asksForTheRestOfASplitRecord() {
        let whole = Self.hello("ads.example.com")
        #expect(ServerNameSniffer.read(Array(whole.prefix(3))) == .needsBytes(5))
        #expect(ServerNameSniffer.read(Array(whole.prefix(20))) == .needsBytes(whole.count))
    }

    @Test(arguments: [1, 7, 100, 512, 16_384], [true, false]) func aHelloInManyRecordsIsReadNextToTheInspection(size: Int, isInspected: Bool) {
        let message = Self.hello(String(repeating: "a", count: 60) + "." + String(repeating: "b", count: 60) + ".example.com").dropFirst(5)
        var stream: [UInt8] = [], at = message.startIndex
        while at < message.endIndex {
            let piece = message[at..<min(at + size, message.endIndex)]
            stream += [0x16, 3, 1, UInt8(piece.count >> 8), UInt8(piece.count & 0xff)] + piece
            at = piece.endIndex
        }
        let engine = InspectionEngine(InspectionSettings(identifies: true))
        var inspection = FlowInspection(.init(localIP: "192.168.1.20", localPort: 50_000, remoteIP: "203.0.113.9", remotePort: 443, datagram: false,
                                              servicePort: 443, incoming: false), outboundLimit: 5 + ProtocolIdentifier.maximumRecord)
        var reader = ServerNameReader(), seen = 0, wanted = isInspected ? ProtocolIdentifier.maximumBytes : 5
        for _ in 0..<32 {
            let end = min(wanted, stream.count), chunk = Array(stream[min(seen, end)..<end])
            var more = 0
            if isInspected, case .peek(let needed) = inspection.consume(chunk, at: seen, outbound: true, engine: engine) { more = needed }
            switch reader.read(chunk, at: seen) {
            case .name(let name): #expect(name.hasSuffix(".example.com")); return
            case .needsBytes(let needed): more = max(more, needed)
            case .none: Issue.record("given up after \(end) bytes"); return
            }
            (seen, wanted) = (end, more)
        }
        Issue.record("not read in time")
    }

    @Test(arguments: [Array("GET / HTTP/1.1\r\n".utf8), [0x16, 3, 1, 0xff, 0xff], [0x16, 3, 1, 0, 4, 9, 9, 9, 9], [0x17, 3, 3, 0, 1, 0]])
    func givesUpOnAnythingElse(bytes: [UInt8]) { #expect(ServerNameSniffer.read(bytes) == .none) }

    @Test(arguments: ["10.0.0.1", "bad name", "", "a..b"])
    func refusesWhatIsNotAHostName(name: String) { #expect(ServerNameSniffer.read(Self.hello(name)) == .none) }

    private func verdict(_ rules: [Rule], name: String) -> Verdict? {
        let request = ConnectionRequest(app: F.req().app, host: nil, ip: "203.0.113.9", port: 443)
        return ServerNameSniffer.denial(of: request, named: name, engine: RuleEngine(.init(rules: rules, groups: [F.group])))
    }

    @Test func aRuleForTheNameCanDeny() {
        #expect(verdict([F.rule(.allow), F.rule(.deny, server: .domain("example.com"))], name: "ads.example.com")?.action == .deny)
    }

    @Test(arguments: ["blocked.example", "blocked.example.", "Blocked.Example."])
    func aDotAtTheEndGetsPastNoRule(name: String) {
        #expect(verdict([F.rule(.allow), F.rule(.deny, server: .host("blocked.example"))], name: name)?.action == .deny)
        #expect(verdict([F.rule(.allow), F.rule(.deny, server: .regex("blocked\\.example"))], name: name)?.action == .deny)
    }

    @Test(arguments: [".", "..", "..."])
    func dotsAtTheEndOfAServerNameAreDropped(dots: String) {
        #expect(ServerNameSniffer.read(Self.hello("blocked.example" + dots)) == .name("blocked.example"))
    }

    @Test func aKnownNameIsOverruledOnlyByWhatNamesServers() {
        func verdict(_ rules: [Rule], lists: [Blocklist] = [], mode: OperatingMode = .silentDeny, host: String = "1-push.example.com") -> Verdict? {
            var c = RuleEngine.Configuration(rules: rules, groups: [F.group], blocklists: lists)
            c.mode = mode
            return ServerNameSniffer.denial(of: ConnectionRequest(app: F.slack, host: host, ip: "203.0.113.9", port: 443), named: "push.example.com", engine: RuleEngine(c))
        }
        let allowed = F.rule(.allow, server: .host("1-push.example.com"))
        #expect(verdict([allowed]) == nil)
        #expect(verdict([allowed, F.rule(.deny)]) == nil)
        #expect(verdict([allowed, F.rule(.deny, server: .host("push.example.com"))])?.action == .deny)
        #expect(verdict([], lists: [F.blocklist(["push.example.com"])], mode: .silentAllow)?.action == .deny)
        #expect(verdict([F.rule(.deny, server: .host("push.example.com"))], host: "Push.Example.com.") == nil)
    }

    @Test(arguments: [[0x47], [0], [0x16, 1], [0x53, 0x53, 0x48]] as [[UInt8]])
    func aShortStartOfSomethingElseIsNotHeld(bytes: [UInt8]) { #expect(ServerNameSniffer.read(bytes) == .none) }

    @Test func theNameNeverAllowsOrAsks() {
        #expect(verdict([F.rule(.deny), F.rule(.allow, server: .domain("example.com"))], name: "ads.example.com") == nil)
        #expect(verdict([F.rule(.ask, server: .domain("example.com"))], name: "ads.example.com") == nil)
        #expect(verdict([], name: "ads.example.com") == nil)
    }
}
