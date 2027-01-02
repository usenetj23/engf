import Foundation
import Testing
@testable import ENGFCore

@Suite("DNS names in the library") struct SuffixTableTests {
    @Test(arguments: 1...8) func decidesAsSetsOfStringsDo(seed: UInt64) {
        var random = SplitMix64(seed: seed)
        let labels = ["a", "b", "ads", "x-1", "cdn", "Track", "_dmarc", "-bad", "", "żółw", "com", "example", "net"]
        func name() -> String {
            (0...random.nextInt(below: 4)).map { _ in labels[random.nextInt(below: labels.count)] }.joined(separator: ".")
                + (random.nextInt(below: 12) == 0 ? "." : "")
        }
        let own = (0..<60).map { _ in name() }
        let lists = (0..<5).map { i in DNSFirewallPolicy.ListSuffixes(list: "L\(i)", action: i < 2 ? .noData : i == 2 ? .nxdomain : nil, suffixes: (0..<60).map { _ in name() }) }
        let policy = DNSFirewallPolicy(blockedSuffixes: own, blockAction: .sinkhole([IPAddress("192.0.2.1")!]), lists: lists)

        func isUsed(_ name: String) -> Bool { DomainName.normalize(name).contains(".") && DomainName.isValid(name) }
        var blocked: [String: DNSBlockAction] = [:], reported: [String: String] = [:]
        for n in own where isUsed(n) { blocked[DomainName.normalize(n)] = policy.blockAction }
        for l in lists { for n in l.suffixes where isUsed(n) {
            let n = DomainName.normalize(n)
            if let action = l.action { blocked[n] = blocked[n] ?? action } else { reported[n] = reported[n] ?? l.list }
        } }
        func covering<T>(_ name: String, _ table: [String: T]) -> (String, T)? {
            var labels = DomainName.normalize(name).split(separator: ".", omittingEmptySubsequences: false)
            while !labels.isEmpty {
                let n = labels.joined(separator: ".")
                if let value = table[n] { return (n, value) }
                labels.removeFirst()
            }
            return nil
        }
        for host in (0..<2_000).map({ _ in name() }) {
            let expected = covering(host, blocked).map { DNSFirewallDecision.blocked(matched: $0.0, action: $0.1) } ?? .forward
            #expect(policy.evaluate(name: host, activeProfile: "default") == expected, "\(host)")
            let report = expected == .forward ? covering(host, reported) : nil
            let found = policy.reported(host, activeProfile: "default")
            #expect(found?.suffix == report?.0 && found?.list == report?.1, "\(host)")
        }
    }

    @Test func normalizingAndCheckingNames() {
        for (text, normal, valid) in [("a.example", "a.example", true), ("A.Example.", "a.example", true), (" a.example\t", "a.example", true), ("", "", false), (".", "", false),
                                      ("a.example..", "a.example", true), ("A.Example.... ", "a.example", true), ("..", "", false), ("a..b", "a..b", false), ("a b", "a b", false), ("-a.b", "-a.b", false), ("a-.b", "a-.b", false), ("_x.b", "_x.b", true), ("ŻÓŁW.pl", "żółw.pl", false),
                                      ("\u{212A}.example", "k.example", true), ("a\u{7f}.b", "a\u{7f}.b", false), (String(repeating: "a", count: 64), String(repeating: "a", count: 64), false)] {
            #expect(DomainName.normalize(text) == normal, "\(text)")
            #expect(DomainName.isValid(text) == valid, "\(text)")
        }
    }
}
