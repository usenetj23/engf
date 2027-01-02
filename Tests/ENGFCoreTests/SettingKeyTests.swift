import Foundation
import Testing
@testable import ENGFCore

@Suite struct SettingKeyTests {
    static let decidesWhatIsLetThrough: Set = [
        StoreKey.appSettings, StoreKey.mode, StoreKey.filterEnabled, StoreKey.monitorOnly, StoreKey.lockdown, StoreKey.pause, StoreKey.revertWindow,
        StoreKey.activeProfileID, StoreKey.profileNetworks, StoreKey.evaluationOrder, StoreKey.savedEvaluationOrder, StoreKey.ruleSeparators,
        StoreKey.separatorPlaces, StoreKey.hostGroups, StoreKey.portGroups, StoreKey.schedules, StoreKey.ruleSubscriptions, StoreKey.syncTombstones,
        StoreKey.syncMergedRules, StoreKey.detectionPolicies, StoreKey.hostsProfiles, StoreKey.hostsOriginal, StoreKey.endedRules,
        StoreKey.acceptedSkippedRows,
    ]
    static let isKeptForThePerson: Set = [
        StoreKey.evidenceGaps,         StoreKey.customAlertRules, StoreKey.logFilters, StoreKey.alertFeedback, StoreKey.findingReviews, StoreKey.syncDismissed,
        StoreKey.syncSealedSeen, StoreKey.tripwireCanaries, StoreKey.appleServicesOffered, StoreKey.trackerListOffered,
        StoreKey.networkFallbackOffered, StoreKey.heldBackProblems, StoreKey.lanBaseline, StoreKey.volumeBaselines, StoreKey.programCountries,
        StoreKey.programListeners, StoreKey.programIndustrial, StoreKey.newApps, StoreKey.aiSeenContacts, StoreKey.launchItems,
        StoreKey.mcpFingerprints, StoreKey.mcpUnread, StoreKey.mcpCleanup, StoreKey.keysCleanup, StoreKey.offenseLedger, StoreKey.handledCriticalAlerts,
        StoreKey.handledReactions, StoreKey.recordedFindings, StoreKey.unsentFindings, StoreKey.unsavedSetup,
    ]
    static let comesBackByItself: Set = [
        StoreKey.blockedTodayStart, StoreKey.flowTrafficSince, StoreKey.flowCountsSince, StoreKey.bootTime, StoreKey.loginSession,
        StoreKey.flawLists, StoreKey.nvd, StoreKey.threatIntelCache, StoreKey.dohList, StoreKey.ruleSubscriptionChecks,
    ]

    static let isNotInTheCopy: Set = [
        StoreKey.blockedTodayStart, StoreKey.flowTrafficSince, StoreKey.flowCountsSince, StoreKey.bootTime, StoreKey.loginSession,
        StoreKey.flawLists, StoreKey.nvd, StoreKey.threatIntelCache, StoreKey.dohList, StoreKey.ruleSubscriptionChecks, StoreKey.evidenceGaps,
        StoreKey.lanBaseline, StoreKey.volumeBaselines, StoreKey.programCountries, StoreKey.programListeners, StoreKey.programIndustrial,
        StoreKey.newApps, StoreKey.aiSeenContacts, StoreKey.launchItems, StoreKey.mcpFingerprints, StoreKey.mcpUnread, StoreKey.mcpCleanup, StoreKey.keysCleanup,
        StoreKey.offenseLedger, StoreKey.handledCriticalAlerts, StoreKey.handledReactions, StoreKey.recordedFindings, StoreKey.unsentFindings, StoreKey.unsavedSetup,
    ]

    private static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    @Test func everyKeyIsInOneGroup() throws {
        let source = try String(contentsOf: Self.root.appendingPathComponent("Sources/ENGFCore/Store/Store.swift"), encoding: .utf8)
        let body = try #require(source.components(separatedBy: "public enum StoreKey {").last?.components(separatedBy: "\n}").first)
        let keys = body.matches(of: /static let \w+(?::\s*String)? = "([^"]+)"/).map { String($0.1) }
        #expect(keys.count > 50 && keys.count == body.components(separatedBy: "static let ").count - 1)
        let groups = [Self.decidesWhatIsLetThrough, Self.isKeptForThePerson, Self.comesBackByItself]
        #expect(Set(keys).subtracting(groups.joined()).sorted() == [], "in no group")
        #expect(groups.map(\.count).reduce(0, +) == keys.count, "in two groups, or gone")
    }

    @Test func thePlanHasTheSameGroups() throws {
        guard let plan = try? String(contentsOf: Self.root.appendingPathComponent("docs/RUST_PLAN.md"), encoding: .utf8) else { return }
        for (number, group) in [Self.decidesWhatIsLetThrough, Self.isKeptForThePerson, Self.comesBackByItself].enumerated() {
            let row = try #require(plan.components(separatedBy: "| | Group | Keys |").last?.components(separatedBy: "\n").first { $0.hasPrefix("| \(number + 1) |") })
            #expect(Set(row.matches(of: /`(\w+)`/).map { String($0.1) }) == group, "group \(number + 1)")
        }
    }
}
