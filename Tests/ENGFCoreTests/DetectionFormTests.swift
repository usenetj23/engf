import Foundation
import Testing
@testable import ENGFCore

@Suite struct DetectionFormTests {
    private func compared<Old: Codable & Equatable>(_ old: Old.Type, _ read: (String) throws -> String?) throws {
        for seed in 0..<800 {
            let item = try RandomSetup(seed: UInt64(seed)).item(old)
            let saved = try JSONEncoder().encode(item)
            let again = try #require(try read(String(decoding: saved, as: UTF8.self)), "seed \(seed)")
            #expect(try JSONDecoder().decode(old, from: Data(again.utf8)) == item, "seed \(seed): \(again)")
        }
    }

    @Test func whatDetectorsRememberComesBack() throws {
        try compared(ReferenceOffenses.self) { try OffenseLedger(saved: $0).saved }
        try compared(ReferenceFeedback.self) { try AlertFeedbackLedger(saved: $0).saved }
        try compared(ReferenceReviews.self) { try FindingReviewLedger(saved: $0).saved }
        try compared(ReferenceLanBaseline.self) { try LanBaselineStore(saved: $0).saved }
        try compared(ReferenceVolumes.self) { try VolumeBaselineState(saved: $0).saved }
        try compared(ReferenceLaunchItems.self) { try LaunchItemLedger(saved: $0).saved }
    }

    @Test func fieldsArriveWhereTheyBelong() throws {
        let one = Date(timeIntervalSinceReferenceDate: 1.5), two = Date(timeIntervalSinceReferenceDate: 2)
        let offense = PatternOffense(kind: "k", entity: "e", count: 3, floorProtected: true, firstSeen: one, lastSeen: two)
        let policy = EscalationPolicy(lookback: 1, escalationFactor: 2, maxTtlSeconds: 3)
        let ledger = try OffenseLedger(saved: #require(OffenseLedger(policy: policy, offenses: ["x": offense]).saved))
        #expect(ledger.policy == policy && ledger.offenses == ["x": offense])
        let mark = AlertMark(kind: "k", entity: "e", count: 3, firstMarkedAt: one, lastMarkedAt: two)
        let feedback = try AlertFeedbackLedger(saved: #require(AlertFeedbackLedger(version: 4, marks: ["y": mark]).saved))
        #expect(feedback.version == 4 && feedback.marks == ["y": mark])
        var device = LanDeviceRecord(address: "10.0.0.1", mac: "m", vendor: "v", hostname: "h", label: "l", blessed: true, firstSeen: one, lastSeen: two, source: "mdns")
        device.address = "FE80::1%en0"
        #expect(try LanBaselineStore(saved: #require(LanBaselineStore(records: [device]).saved)).records == [device])
        let volumes = try VolumeBaselineState(saved: #require(VolumeBaselineState(baselines: ["a": TrafficBaseline(mean: 1, spread: 2, samples: 3, peak: 4)], lastBucket: 5).saved))
        let baseline = try #require(volumes.baselines["a"])
        #expect((baseline.mean, baseline.spread, baseline.samples, baseline.peak) == (1, 2, 3, 4) && volumes.lastBucket == 5)
        #expect(VolumeBaselineState(baselines: ["a": TrafficBaseline(mean: .nan)]).saved == nil)
        for text in ["", "7", "[]"] { #expect(throws: (any Error).self) { try OffenseLedger(saved: text) } }
    }

    @Test func offensesHaveALimit() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        var ledger = OffenseLedger()
        func record(_ number: Int, isLasting: Bool = false) {
            let at = start.addingTimeInterval(Double(number))
            ledger.record(.portScan, entity: "h\(number)", first: at, last: at, isLasting: isLasting)
        }
        record(0, isLasting: true)
        for number in 1...(OffenseLedger.capacity + 2) { record(number) }
        let kept = Set(ledger.offenses.values.map(\.entity))
        #expect(kept.count == OffenseLedger.capacity && kept.contains("h0") && !kept.contains("h1") && !kept.contains("h3") && kept.contains("h4"))
        let many = (0..<OffenseLedger.capacity + 9).map { PatternOffense(kind: "k", entity: "e\($0)", firstSeen: start, lastSeen: start.addingTimeInterval(Double($0))) }
        let cut = OffenseLedger(policy: ledger.policy, offenses: Dictionary(uniqueKeysWithValues: many.map { ($0.id, $0) }))
        #expect(cut.offenses.count == OffenseLedger.capacity && cut.offenses["k|e8"] == nil && cut.offenses["k|e9"] != nil)
    }


    @Test func customRulesAreWrittenAsBefore() throws {
        for seed in 0..<800 {
            let setup = RandomSetup(seed: UInt64(seed)), decoder = ReferenceCustomRuleFile.decoder, encoder = ReferenceCustomRuleFile.encoder
            let rules = try (0..<setup.number(below: 4)).map { _ in
                try decoder.decode(ReferenceCustomRule.self, from: encoder.encode(setup.value(ReferenceCustomRule.self)))
            }
            let saved = try ReferenceCustomRuleFile.text(rules)
            let read = CustomAlertRuleJSON.importRules(saved)
            #expect(read.dropped.isEmpty && read.rules.map(\.title) == rules.map(\.title) && read.rules.map(\.lastHitAt) == rules.map(\.lastHitAt), "seed \(seed)")
            #expect(try CustomAlertRuleJSON.exportRules(read.rules) == saved, "seed \(seed)")
        }
    }

    @Test func spacesAroundAValueGoAsBefore() throws {
        for scalar in (0...0x3100).compactMap(Unicode.Scalar.init) where scalar != "\"" && scalar != "\\" && scalar.value > 0x1f || scalar == "\t" {
            let value = scalar == "\t" ? "\\t" : String(scalar)
            let rule = #"{"title":"t","clauses":[{"field":"ja3","op":"equals","values":["\#(value)a\#(value)"]}]}"#
            let old = try ReferenceCustomRuleFile.decoder.decode(ReferenceCustomRule.self, from: Data(rule.utf8))
            #expect(CustomAlertRuleJSON.importRules("[\(rule)]").rules.first?.clauses[0].values == old.clauses[0].values, "U+\(String(scalar.value, radix: 16))")
        }
    }

    @Test func aRuleNobodyCanReadStaysInTheSetting() async throws {
        let store = try Store(location: .memory)
        let good = CustomAlertRule(title: "Good", clauses: [CustomRuleClause(field: .remotePort, op: .equals, values: ["22"])], createdAt: Date(timeIntervalSince1970: 0))
        let text = try CustomAlertRuleJSON.exportRules([good, CustomAlertRule(title: "Later", clauses: good.clauses)])
        let at = try #require(text.range(of: "\"equals\"", options: .backwards))
        try await store.setSetting(StoreKey.customAlertRules, text.replacingCharacters(in: at, with: "\"soundsLike\""))
        let saved = try CustomAlertRuleJSON.saved(#require(await store.setting(StoreKey.customAlertRules)))
        #expect(saved.rules == [good] && saved.rejected.count == 1)
        for rules in [saved.rules, []] {
            try await store.setSetting(StoreKey.customAlertRules, CustomAlertRuleJSON.exportRules(rules))
            let again = try #require(await store.setting(StoreKey.customAlertRules))
            #expect(again.contains("soundsLike") && again.contains("Later") && again.contains("Good") == !rules.isEmpty)
        }
        #expect(throws: (any Error).self) { try CustomAlertRuleJSON.saved("{") }
    }


    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_HISTORY_TRIAL"] != nil)) func aCopyReadsAlike() async throws {
        let copy = try #require(ProcessInfo.processInfo.environment["ENGF_HISTORY_TRIAL"])
        #expect(SavedSetupCopyTests.problem(with: copy) == nil)
        let source = try SQLiteDatabase(path: copy, isReadOnly: true), store = try Store(location: .memory)
        var writes = 0
        func value(_ key: String) throws -> String? { try source.query("SELECT value FROM settings WHERE key = ?", [.text(key)]) { $0.text(0) }.first }
        func alike<Old: Codable & Equatable>(_ old: Old.Type, _ key: String, _ again: (String) throws -> String?) async throws {
            guard let saved = try value(key) else { return print("DETECTION \(key): not saved") }
            let before = try JSONDecoder().decode(old, from: Data(saved.utf8))
            try await store.setSetting(key, saved)
            for _ in 0..<100 {
                let text = try #require(await store.setting(key))
                try await store.setSetting(key, #require(try again(text)))
                writes += 1
            }
            let after = try JSONDecoder().decode(old, from: Data(#require(await store.setting(key)).utf8))
            #expect(before == after, "\(key)")
            print("DETECTION \(key): \(saved.utf8.count) bytes, alike \(before == after)")
        }
        try await alike(ReferenceOffenses.self, StoreKey.offenseLedger) { try OffenseLedger(saved: $0).saved }
        try await alike(ReferenceFeedback.self, StoreKey.alertFeedback) { try AlertFeedbackLedger(saved: $0).saved }
        try await alike(ReferenceReviews.self, StoreKey.findingReviews) { try FindingReviewLedger(saved: $0).saved }
        try await alike(ReferenceLanBaseline.self, StoreKey.lanBaseline) { try LanBaselineStore(saved: $0).saved }
        try await alike(ReferenceVolumes.self, StoreKey.volumeBaselines) { try VolumeBaselineState(saved: $0).saved }
        try await alike(ReferenceLaunchItems.self, StoreKey.launchItems) { try LaunchItemLedger(saved: $0).saved }
        try await alike([String: DetectionPolicy].self, StoreKey.detectionPolicies) {
            try String(decoding: JSONEncoder().encode(JSONDecoder().decode([String: DetectionPolicy].self, from: Data($0.utf8))), as: UTF8.self)
        }
        if let rules = try value(StoreKey.customAlertRules) {
            let read = try CustomAlertRuleJSON.saved(rules)
            #expect(try read.rejected.isEmpty && CustomAlertRuleJSON.exportRules(read.rules) == rules)
            print("DETECTION customAlertRules: \(read.rules.count) rules")
        }
        print("DETECTION writes \(writes)")
    }
}
