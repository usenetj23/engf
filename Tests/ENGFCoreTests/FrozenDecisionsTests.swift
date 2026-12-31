import Foundation
import Testing
@testable import ENGFCore

@Suite("Frozen decisions") struct FrozenDecisionsTests {
    static let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appending(path: "Fixtures/rule-decisions.json")

    struct Frozen: Codable { var apps: [AppIdentity], sets: [RuleSet] }

    struct RuleSet: Codable {
        var configuration: RuleEngine.Configuration
        var activeInterfaceKinds: Set<NetworkInterface.Kind>?
        var cases: [Case]
    }

    struct Case: Codable {
        var app: Int, host: String?, ip: String?, port: UInt16, transport: TransportProtocol, incoming: Bool, interface: NetworkInterface
        var local: Bool, link: Bool, broadcast: Bool, localPort: UInt16?, aliases: [String]?, isOpen: Bool
        var expected: Outcome

        func request(_ apps: [AppIdentity]) -> ConnectionRequest {
            var r = ConnectionRequest(app: apps[app], host: host, ip: ip, port: port, transport: transport, direction: incoming ? .incoming : .outgoing,
                                      interface: interface, onLocalSubnet: local, localPort: localPort, onLinkSubnet: link)
            r.host = host; r.onSubnetBroadcast = broadcast
            if let host, let aliases { r.aliases = [host: aliases] }
            return r
        }
    }

    struct Outcome: Codable, Equatable {
        var action: RuleAction, source: Verdict.Source, wouldHave: RuleAction?
        var reason: String?
        var applying: [Int], extras: [Int]
        var explained: [String], namesServer: Bool

        init(_ engine: RuleEngine, _ rules: [Rule], _ request: ConnectionRequest, isOpen: Bool) {
            let verdict = engine.evaluate(request, now: Fx.t0, isOpen: isOpen)
            (action, source, wouldHave) = (verdict.action, verdict.source, verdict.wouldHave)
            reason = switch verdict.source { case .paused, .dataLimit: nil; default: verdict.reason }
            let places = Dictionary(uniqueKeysWithValues: rules.enumerated().map { ($1.id, $0) })
            applying = engine.applicableRules(for: request, now: Fx.t0).compactMap { places[$0.id] }
            extras = engine.extraRules(for: request, now: Fx.t0).compactMap { places[$0.id] }
            explained = engine.explain(request, now: Fx.t0).map { e in
                "\(places[e.rule.id] ?? -1)\(e.decided ? " decided" : "")" + e.failed.map { " \($0.kind.rawValue)" }.joined()
            }
            namesServer = engine.hasNamedServerRule(for: request.app, now: Fx.t0)
        }
    }

    private static func engine(_ set: RuleSet) -> RuleEngine {
        var c = set.configuration
        c.activeInterfaceKinds = set.activeInterfaceKinds
        return RuleEngine(c) { ip in ip.hasPrefix("203.") ? "PL" : ip.hasPrefix("198.") ? "de" : nil }
    }

    @Test func areStillTheSame() throws {
        var frozen = try JSONDecoder().decode(Frozen.self, from: Data(contentsOf: Self.file)), sources = Set<String>(), count = 0
        for place in frozen.sets.indices {
            let set = frozen.sets[place], engine = Self.engine(set)
            try #require(!engine.isRefused)
            for (number, known) in set.cases.enumerated() {
                let found = Outcome(engine, set.configuration.rules, known.request(frozen.apps), isOpen: known.isOpen)
                if ProcessInfo.processInfo.environment["ENGF_RECORD_DECISIONS"] == "1" { frozen.sets[place].cases[number].expected = found }
                else { #expect(found == known.expected, "set \(place), case \(number)") }
                sources.insert(String("\(found.source)".prefix { $0 != "(" })); count += 1
            }
        }
        #expect(count > 600 && sources.count >= 12)
        if ProcessInfo.processInfo.environment["ENGF_RECORD_DECISIONS"] == "1" { try Self.write(frozen) }
    }

    static func write(_ frozen: Frozen) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let text = String(decoding: try encoder.encode(frozen), as: UTF8.self)
            .replacingOccurrences(of: "{\"activeInterfaceKinds\"", with: "\n{\"activeInterfaceKinds\"").replacingOccurrences(of: "{\"app\":", with: "\n{\"app\":")
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: file)
    }
}
