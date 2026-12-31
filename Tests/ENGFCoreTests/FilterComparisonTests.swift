import Foundation
import Testing
@testable import ENGFCore

@Suite struct FilterComparisonTests {
    private static let lists = [Blocklist(name: "L", source: .builtIn(version: 1), entries: BlocklistEntries(["ads.example", "10.0.0.0/8"].compactMap(BlocklistEntry.init)), updatedAt: Date(timeIntervalSinceReferenceDate: 7.1)),
                                Blocklist(name: "Empty", source: .builtIn(version: 1))]

    private static func fitting(_ seed: UInt64) throws -> FilterConfiguration {
        var c = try FilterReadsTests.setup(RandomSetup(seed: seed))
        c.blocklists = lists
        c.listSchedules = [:]; c.listGroupSchedules = [:]
        c.revertWindow = nil
        let wrong = Set(ConfigurationValidator.check(c).filter(\.holdsBack).compactMap(\.ruleID))
        c.rules.removeAll { wrong.contains($0.id) }
        return c
    }

    @Test func bothMakeTheSameOfIt() throws {
        var whole = 0
        for seed in 0..<300 as Range<UInt64> {
            let c = try Self.fitting(seed)
            #expect(try FilterComparison(c).differences == [:], "seed \(seed)")
            if !ConfigurationValidator.check(c).contains(where: \.holdsBack) { whole += 1 }
        }
        #expect(whole > 50, "\(whole)")
    }

    @Test func everyDifferenceIsTold() throws {
        let group = RuleGroup(name: "G"), schedule = Schedule(name: "S")
        var rule = Rule(action: .deny, condition: RuleCondition(), groupID: group.id)
        rule.condition.server = .host("secret.example"); rule.scheduleID = schedule.id
        var c = FilterConfiguration(rules: [rule], groups: [group], blocklists: Self.lists)
        c.schedules = [schedule]; c.routingEnabled = true
        func kinds(_ text: String, _ other: String) throws -> [String] {
            let found = try FilterComparison(c) { data in
                let changed = String(decoding: data, as: UTF8.self).replacingOccurrences(of: text, with: other)
                #expect(Data(changed.utf8) != data, "\(text)")
                return Data(changed.utf8)
            }
            #expect(!found.summary.contains("example"))
            return found.kinds
        }
        #expect(try FilterComparison(c).summary == "same")
        #expect(try kinds("secret.example", "secres.example") == ["members", "rules"])
        #expect(try kinds("ads.example", "adz.example") == ["lists"])
        #expect(try kinds("\"routingEnabled\":true", "\"routingEnabled\":false") == ["members", "routes"])
        #expect(try kinds("\"scheduleID\":\"\(schedule.id.uuidString)\"", "\"scheduleID\":\"\(UUID().uuidString)\"") == ["members", "problems"])
        #expect(try kinds("\"filterEnabled\":true", "\"filterEnabled\":7") == ["reading"])
    }
}
