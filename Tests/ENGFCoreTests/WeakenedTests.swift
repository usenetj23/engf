import Foundation
import Testing
@testable import ENGFCore

@Suite("Weakened settings") struct WeakenedTests {
    private struct Maker {
        var random = SeededGenerator(21)
        let cards: [SyncCard]

        mutating func pick<T>(_ values: [T]) -> T { values.randomElement(using: &random)! }
        mutating func some<T>(_ values: [T]) -> [T] { values.filter { _ in Bool.random(using: &random) } }

        mutating func settings() throws -> AppSettings {
            var json = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(AppSettings())) as? [String: Any])
            for (name, value) in json.sorted(by: { $0.key < $1.key }) where CFGetTypeID(value as CFTypeRef) == CFBooleanGetTypeID() { json[name] = pick([true, true, false]) }
            var s = try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: json))
            s.newAppReportDays = pick([0, 7, 14]); s.attackPatternAutoBlockTTLMinutes = pick([5, 15, 60]); s.alertTimeout = pick([30, 60, 120])
            s.historyRetentionDays = pick([7, 30, 90]); s.evidenceRetentionDays = pick([7, 14, 30])
            (s.captureAccessMode, s.fileProtectionMode, s.secretAccessMode) = (pick([.off, .monitor, .enforce]), pick([.off, .monitor, .enforce]), pick([.off, .monitor, .enforce]))
            (s.envFileMode, s.encryptionMode) = (pick([.off, .monitor, .enforce]), pick([.off, .monitor, .enforce]))
            s.connectionRates = ConnectionRatePolicy(mode: pick([.off, .warn, .block]), maxConnections: pick([50, 100, 300]), windowSeconds: pick([10, 30, 60]), blockMinutes: pick([5, 10]),
                                                     detectsScans: pick([true, false]))
            s.inspectionCatalogRules = Set(some([1, 2, 3])); s.inspectionDropRules = Set(some([4, 5]))
            s.dnsBlockedSuffixes = some(["a.example", "zażółć.example", "b.example"]); s.dnsBlockedTypes = some([1, 28, 65])
            s.callModeApps = some([AppRef(name: "A", bundleID: "a"), AppRef(name: "B", path: "/b")])
            s.launchRules = some([(LaunchRule.Kind.codeHash, "ab"), (.signingID, "com.x"), (.signingID, "com.y")]).map {
                LaunchRule(kind: $0.0, value: $0.1, teamID: pick([nil, "T"]), name: pick(["n", "m"]), allow: pick([true, false]))
            }
            let id = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
            func rules() -> [CaptureAccessRule] {
                some(["/a", nil, "/ż"]).map { CaptureAccessRule(id: pick([id, UUID()]), signingID: pick(["com.x", nil]), teamID: pick([nil, "T"]), path: $0, allow: pick([true, false]), place: pick([nil, "p"])) }
            }
            (s.captureAccessRules, s.secretAccessRules, s.encryptionRules, s.envFileRules) = (rules(), rules(), rules(), rules())
            s.launchAllowances = some(["/l", "/m"]).map { LaunchAllowance(id: id, kind: .stamp, value: $0, stamp: pick(["1", "2"]), name: "S") }
            s.appLimits = some(["a", "b"]).map { appID in
                AppLimit(appID: appID, app: AppRef(name: "A", bundleID: pick(["com.a", "com.a.helper", "com.ab", nil]), teamID: pick([nil, "T"]), path: pick([nil, "/a"])),
                         dailyBytes: pick([nil, 0, 5, 9]), downBytesPerSecond: pick([nil, 0, 100, 200]), upBytesPerSecond: pick([nil, 100, 200]), limitsOtherUDP: pick([true, false]),
                         liftedDay: pick([nil, 3]))
            }
            s.alertsClearedAt = pick([nil, Date(timeIntervalSince1970: 5), Date(timeIntervalSince1970: 9.5)])
            (s.syslogTarget, s.syslogTransport, s.syslogPinnedSHA256) = (pick(["", "one", "two"]), pick([.udp, .tls, .tcp]), pick(["", "aa", "bb"]))
            (s.webhookURL, s.detonationAnalyzerPath, s.dnsUpstreamURL, s.exitLookupURL) = (pick(["", "https://a", "https://b"]), pick(["", "/x"]), pick(["", "https://d"]), pick(["", "https://e"]))
            (s.aiEndpointURL, s.threatIntelBaseURL, s.dnsSinkholeAddress) = (pick(["", "https://f"]), pick(["", "https://g"]), pick(["", "0.0.0.0"]))
            s.dnsAppResolvers = some(["com.a 9.9.9.9", "com.b 1.1.1.1"]); s.dnsOverrides = some(["a 1.2.3.4", "b 1.2.3.4"])
            s.inspectionExemptApps = some([AppRef(name: "A", bundleID: "a"), AppRef(name: "B", path: "/b")])
            s.alertsIgnoredHosts = some(["h", "g"]); s.alertsIgnoredKinds = some(["beacon", "unknownKind"]); s.localRanges = some(["10.0.0.0/8", "192.168.0.0/16"])
            s.ruleSyncFolders = some(["/f", "/g"])
            s.ruleSyncTrustedPeers = some([0, 1]).map { cards[$0 * 2 + pick([0, 1])] }
            return s
        }
    }

    @available(macOS 26.0, *)
    @Test func theLibraryNamesWhatSwiftNamed() throws {
        let cards = try ["one", "one", "two", "two"].map { try SyncIdentity(id: $0).card(name: "Mac \($0)") }
        var maker = Maker(cards: cards), sentences: Set<String> = []
        for round in 0..<600 {
            let old = try maker.settings()
            var new = try maker.settings()
            if maker.pick([true, false]) { new.appLimits = old.appLimits; new.encryptionRules = old.encryptionRules }
            let found = old.loweredProtection(by: new)
            #expect(found == old.referenceLoweredProtection(by: new), "round \(round)")
            #expect(new.loweredProtection(by: new).isEmpty)
            sentences.formUnion(found.map { $0.filter { !$0.isNumber } })
        }
        #expect(sentences.count >= 116, "\(sentences.count)")
    }
}
