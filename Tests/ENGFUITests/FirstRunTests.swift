import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("First run") struct FirstRunTests {
    let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func model(at now: Date) -> AppModel {
        let m = AppModel.preview
        m.clock = { now }
        return m
    }

    @Test(arguments: [(NewConnectionChoice.ask, OperatingMode.alert),
                      (.allow, .silentAllow),
                      (.deny, .silentDeny)])
    func choiceSetsTheMode(choice: NewConnectionChoice, mode: OperatingMode) {
        let m = model(at: start)
        m.chooseNewConnections(choice)
        #expect(m.mode == mode && m.settings.learningUntil == nil)
    }

    @Test func learningAllowsForThreeDaysThenAsks() {
        let m = model(at: start)
        m.chooseNewConnections(.learn)
        let end = start.addingTimeInterval(3 * 86_400)
        #expect(m.mode == .silentAllow && m.settings.learningUntil == end)
        m.endLearningIfDue(now: end.addingTimeInterval(-1))
        #expect(m.mode == .silentAllow && m.settings.learningUntil == end)
        m.endLearningIfDue(now: end)
        #expect(m.mode == .alert && m.settings.learningUntil == nil)
    }

    @Test func choosingAModeByHandEndsLearning() {
        let m = model(at: start)
        m.chooseNewConnections(.learn)
        m.setMode(.silentDeny, by: .user)
        #expect(m.settings.learningUntil == nil)
        m.endLearningIfDue(now: start.addingTimeInterval(10 * 86_400))
        #expect(m.mode == .silentDeny)
    }

    @Test func profileSwitchKeepsLearningUnlessTheProfileIsStricter() {
        let m = model(at: start)
        m.chooseNewConnections(.learn)
        let home = Profile(name: "Home", mode: .alert)
        let cafe = Profile(name: "Cafe", mode: .silentDeny)
        m.profiles += [home, cafe]
        m.switchProfile(home.id)
        #expect(m.mode == .silentAllow)
        m.switchProfile(cafe.id)
        #expect(m.mode == .silentDeny)
        m.endLearningIfDue(now: start.addingTimeInterval(4 * 86_400))
        #expect(m.mode == .silentDeny && m.settings.learningUntil == nil)
    }

    @Test func finishingStoresTheAnswersOnce() {
        let m = model(at: start)
        m.trackerListOfferPending = true
        m.finishFirstRun(FirstRunAnswers(connections: .deny, blockTrackers: false, listURLs: [], cityLocations: false))
        #expect(m.settings.hasCompletedOnboarding && m.mode == .silentDeny)
        #expect(!m.trackerListOfferPending && m.blocklists.isEmpty)
    }

    @Test(arguments: [true, false])
    func finishingSetsTheRuleOrder(topToBottom: Bool) {
        let m = model(at: start)
        m.finishFirstRun(FirstRunAnswers(connections: .ask, blockTrackers: false, listURLs: [], cityLocations: false,
                                         topToBottom: topToBottom))
        #expect(m.isTopToBottom == topToBottom)
    }

    @Test func ruleOrderIsAskedOnlyOnAFreshInstall() {
        #expect(OnboardingSheet.pages(freshInstall: true).contains(.order))
        #expect(!OnboardingSheet.pages(freshInstall: false).contains(.order))
    }

    @Test func restoringABackupIsOfferedOnlyOnAFreshInstall() {
        #expect(OnboardingSheet.pages(freshInstall: true).contains(.restore))
        #expect(!OnboardingSheet.pages(freshInstall: false).contains(.restore))
    }

    @Test func offeredListsAreKnownPresets() {
        let known = Set(BlocklistSubscription.presets.map(\.url))
        #expect(!FirstRunAnswers.offeredLists.isEmpty)
        #expect(FirstRunAnswers.offeredLists.allSatisfy { known.contains($0.url) })
    }

    @Test func learningEndSurvivesSaving() throws {
        var settings = AppSettings()
        settings.learningUntil = start
        let decoded = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings))
        #expect(decoded.learningUntil == start)
    }
}
