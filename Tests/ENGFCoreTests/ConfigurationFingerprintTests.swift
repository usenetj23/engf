import Foundation
import Testing
@testable import ENGFCore

@Suite struct ConfigurationFingerprintTests {
    private func fingerprint(_ change: (inout Rule) -> Void) -> (before: Int, after: Int) {
        var rule = Rule(id: UUID(uuidString: "7E570000-0000-0000-0000-000000000001")!, action: .allow, condition: RuleCondition(), groupID: UUID(uuidString: "7E570000-0000-0000-0000-0000000000AA")!)
        let before = RuleEngine.Configuration(rules: [rule]).fingerprint
        change(&rule)
        return (before, RuleEngine.Configuration(rules: [rule]).fingerprint)
    }

    @Test func vpnPolicyChangesTheFingerprint() {
        let result = fingerprint { $0.vpn = .required }
        #expect(result.before != result.after)
    }

    @Test func helpersChangeTheFingerprint() {
        let result = fingerprint { $0.coversHelpers = true }
        #expect(result.before != result.after)
    }

    @Test func blockUnlessAllowedChangesTheFingerprint() {
        let result = fingerprint { $0.blocksUnlessAllowed = true }
        #expect(result.before != result.after)
    }

    @Test func extrasChangeTheFingerprint() {
        let result = fingerprint { $0.extras = RuleExtras(capture: true) }
        #expect(result.before != result.after)
    }

    @Test func matchStatisticsLeaveTheFingerprint() {
        let result = fingerprint { $0.matchCount += 1; $0.lastMatchedAt = Date() }
        #expect(result.before == result.after)
    }
}
