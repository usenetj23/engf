import Foundation
import Testing
@testable import ENGFUI
@testable import ENGFCore

@Suite("Profile by the day's data") @MainActor struct ProfileDataLimitTests {
    private let noon = Calendar.current.date(bySettingHour: 12, minute: 0, second: 0, of: Date())!
    private var tomorrow: Date { Calendar.current.date(byAdding: .day, value: 1, to: noon)! }

    private func model(launched: Bool = true) -> (AppModel, home: UUID, saver: UUID) {
        let m = AppModel.preview
        m.clock = { [noon] in noon }
        var home = m.addProfile(name: "Home")
        home.autoSwitch = true
        home.wifiNetworks = ["HomeNet"]
        m.updateProfile(home)
        var saver = m.addProfile(name: "Saver")
        saver.activatesAtDailyBytes = 1000
        m.updateProfile(saver)
        if launched { m.networkChanged(NetworkContext(ssid: "HomeNet")) }
        return (m, home.id, saver.id)
    }

    private func use(_ m: AppModel, _ received: UInt64, _ sent: UInt64 = 0, app: AppIdentity = T.slack) {
        m.ledger.record(app: app, at: noon, bytesIn: received, bytesOut: sent)
    }

    @Test func theLimitSwitchesItOnAndTheNextDayGivesTheNetworksProfileBack() {
        let (m, home, saver) = model()
        use(m, 600, 399)
        m.applySchedules(at: noon)
        #expect(m.activeProfileID == home)
        use(m, 1, app: T.browser)
        m.applySchedules(at: noon)
        #expect(m.activeProfileID == saver)
        m.applySchedules(at: tomorrow)
        #expect(m.activeProfileID == home)
    }

    @Test func anotherNetworkDoesNotSwitchItOff() {
        let (m, home, saver) = model()
        use(m, 2000)
        m.applySchedules(at: noon)
        m.networkChanged(NetworkContext(ssid: "Hotel Guest"))
        #expect(m.activeProfileID == saver)
        m.networkChanged(NetworkContext(ssid: "HomeNet"))
        #expect(m.activeProfileID == saver)
        m.applySchedules(at: tomorrow)
        #expect(m.activeProfileID == home)
    }

    @Test func aProfileChosenByHandAfterwardsStays() {
        let (m, home, _) = model()
        use(m, 2000)
        m.applySchedules(at: noon)
        m.switchProfile(home, by: .user)
        m.applySchedules(at: noon)
        #expect(m.activeProfileID == home)
        m.networkChanged(NetworkContext(ssid: "Hotel Guest"))
        #expect(m.activeProfileID != home, "a profile picked by hand follows the network as before")
    }

    @Test func aProfileChosenByHandOutlastsTheLimit() {
        let (m, _, _) = model()
        let strict = m.addProfile(name: "Strict")
        use(m, 2000)
        m.applySchedules(at: noon)
        m.switchProfile(strict.id, by: .user)
        m.applySchedules(at: tomorrow)
        #expect(m.activeProfileID == strict.id)
    }

    @Test func aScheduleOpenWhenTheLimitEndsIsNotSkipped() {
        let (m, _, saver) = model()
        use(m, 2000)
        m.applySchedules(at: noon)
        #expect(m.activeProfileID == saver)
        let always = Schedule(name: "Always")
        m.put(schedules: [always])
        var work = m.addProfile(name: "Work")
        work.scheduleID = always.id
        m.updateProfile(work)
        m.clock = { [tomorrow] in tomorrow }
        m.networkChanged(NetworkContext(ssid: "Office"))
        m.applySchedules(at: tomorrow)
        #expect(m.activeProfileID == work.id)
    }

    @Test func aLimitReachedBeforeTheLaunchHoldsFromTheStart() {
        let (m, home, saver) = model(launched: false)
        use(m, 2000)
        m.networkChanged(NetworkContext(ssid: "HomeNet"))
        #expect(m.activeProfileID == saver)
        m.applySchedules(at: tomorrow)
        #expect(m.activeProfileID == home)
    }

    @Test func anotherNetworkOnTheNextDayIsNotHeldByYesterday() {
        let (m, _, saver) = model()
        use(m, 2000)
        m.applySchedules(at: noon)
        m.clock = { [tomorrow] in tomorrow }
        m.networkChanged(NetworkContext(ssid: "Hotel Guest"))
        #expect(m.activeProfileID != saver)
    }

    @Test func aCallKeepsItsProfileAndGivesBackTheRightOne() throws {
        let (m, home, saver) = model()
        let call = m.addProfile(name: "Call")
        m.updateSettings(by: .user) { $0.callProfileID = call.id }
        use(m, 2000)
        m.applySchedules(at: noon)
        func observe(_ inUse: Bool, from start: Date) { for s in 0..<60 { m.observeMicrophone(inUse: inUse, at: start.addingTimeInterval(Double(s))) } }
        observe(true, from: noon)
        #expect(m.activeProfileID == call.id)
        m.networkChanged(NetworkContext(ssid: "Hotel Guest"))
        #expect(m.activeProfileID == call.id)
        observe(false, from: noon.addingTimeInterval(100))
        #expect(m.activeProfileID == saver)
        m.networkChanged(NetworkContext(ssid: "HomeNet"))
        observe(true, from: noon.addingTimeInterval(200))
        m.applySchedules(at: tomorrow)
        #expect(m.activeProfileID == call.id)
        observe(false, from: noon.addingTimeInterval(300))
        #expect(m.activeProfileID == home)
    }

    @Test func itComesBeforeAnOpenScheduleWhichFollowsTheNextDay() {
        let (m, _, saver) = model()
        let always = Schedule(name: "Always")
        m.put(schedules: [always])
        var work = m.addProfile(name: "Work")
        work.scheduleID = always.id
        m.updateProfile(work)
        m.applySchedules(at: noon)
        #expect(m.activeProfileID == work.id)
        use(m, 2000)
        m.applySchedules(at: noon)
        #expect(m.activeProfileID == saver)
        m.applySchedules(at: tomorrow)
        #expect(m.activeProfileID == work.id)
    }

    @Test func removingTheLimitOrAutomaticSwitchingTakesEffect() {
        let (m, home, saver) = model()
        use(m, 2000)
        m.updateSettings(by: .user) { $0.switchProfilesAutomatically = false }
        m.applySchedules(at: noon)
        #expect(m.activeProfileID == home)
        m.updateSettings(by: .user) { $0.switchProfilesAutomatically = true }
        m.applySchedules(at: noon)
        #expect(m.activeProfileID == saver)
        m.editProfile(saver) { $0.activatesAtDailyBytes = nil }
        m.applySchedules(at: noon)
        #expect(m.activeProfileID == home)
    }

    @Test func aProfileOfAnotherMacIsNotSwitchedOn() {
        let (m, home, saver) = model()
        m.editProfile(saver) { $0.machineID = "another-mac" }
        use(m, 2000)
        m.applySchedules(at: noon)
        #expect(m.activeProfileID == home)
    }

    @Test func ofSeveralReachedTheHighestLimitWins() {
        func profile(_ name: String, _ limit: UInt64?, _ order: Int) -> Profile {
            var p = Profile(name: name, sortOrder: order)
            p.activatesAtDailyBytes = limit
            return p
        }
        let all = [profile("Low", 10, 0), profile("High", 20, 1), profile("Same", 20, 2), profile("None", nil, 3), profile("Zero", 0, 4)]
        #expect(ProfileSwitcher.overDataLimit(all, used: 9) == nil)
        #expect(ProfileSwitcher.overDataLimit(all, used: 10)?.name == "Low")
        #expect(ProfileSwitcher.overDataLimit(all, used: 25)?.name == "High")
    }

    @Test func theLimitNeedsTheSettingsLockOpenAndShowsInTheSubtitle() {
        let before = Profile(name: "Saver")
        var after = before
        after.activatesAtDailyBytes = 5_000_000_000
        #expect(!RuleTightening.onlyTightens(before, to: after))
        #expect(after.subtitle().hasPrefix("After "))
        #expect(before.subtitle() == "Manual only")
    }
}
