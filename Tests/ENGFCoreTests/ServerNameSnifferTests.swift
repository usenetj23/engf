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

    @Test func theNameNeverAllowsOrAsks() {
        #expect(verdict([F.rule(.deny), F.rule(.allow, server: .domain("example.com"))], name: "ads.example.com") == nil)
        #expect(verdict([F.rule(.ask, server: .domain("example.com"))], name: "ads.example.com") == nil)
        #expect(verdict([], name: "ads.example.com") == nil)
    }
}
