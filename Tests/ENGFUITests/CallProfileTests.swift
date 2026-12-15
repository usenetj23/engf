import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Profile during calls") struct CallProfileTests {
    private let t0 = Date(timeIntervalSince1970: 2_000_000)

    private func model() throws -> (AppModel, home: Profile, call: Profile) {
        let m = AppModel(store: try Store(location: .memory))
        m.bootstrapDefaults()
        let call = m.addProfile(name: "Call")
        let home = try #require(m.profiles.first { $0.id != call.id })
        m.switchProfile(home.id)
        m.updateSettings { $0.callProfileID = call.id }
        return (m, home, call)
    }

    private func listen(_ m: AppModel, inUse: Bool, from: TimeInterval, to: TimeInterval) {
        var t = from
        while t <= to { m.observeMicrophone(inUse: inUse, at: t0.addingTimeInterval(t)); t += 1 }
    }

    @Test func aCallSwitchesToTheCallProfileAndBack() throws {
        let (m, home, call) = try model()
        listen(m, inUse: true, from: 0, to: 5)
        #expect(m.activeProfileID == call.id && m.isOnCall)
        listen(m, inUse: false, from: 6, to: 40)
        #expect(m.activeProfileID == home.id && !m.isOnCall)
    }

    @Test func withoutAChosenProfileNothingChanges() throws {
        let (m, home, _) = try model()
        m.updateSettings { $0.callProfileID = nil }
        listen(m, inUse: true, from: 0, to: 10)
        #expect(m.activeProfileID == home.id && !m.isOnCall)
    }

    @Test func aProfileChosenDuringTheCallIsKept() throws {
        let (m, home, call) = try model()
        let other = m.addProfile(name: "Other")
        listen(m, inUse: true, from: 0, to: 5)
        #expect(m.activeProfileID == call.id)
        m.switchProfile(other.id)
        listen(m, inUse: false, from: 6, to: 40)
        #expect(m.activeProfileID == other.id && home.id != other.id)
    }
}

@MainActor @Suite("Profile during calls, edge cases") struct CallProfileEdgeTests {
    private let t0 = Date(timeIntervalSince1970: 2_000_000)

    private func model() throws -> (AppModel, home: Profile, call: Profile) {
        let m = AppModel(store: try Store(location: .memory))
        m.bootstrapDefaults()
        let call = m.addProfile(name: "Call")
        let home = try #require(m.profiles.first { $0.id != call.id })
        m.switchProfile(home.id)
        m.updateSettings { $0.callProfileID = call.id }
        return (m, home, call)
    }

    private func listen(_ m: AppModel, inUse: Bool, from: TimeInterval, to: TimeInterval) {
        var t = from
        while t <= to { m.observeMicrophone(inUse: inUse, at: t0.addingTimeInterval(t)); t += 1 }
    }

    @Test func aProfileChosenByHandStaysWhenTheSettingWasTurnedOffDuringTheCall() throws {
        let (m, _, call) = try model()
        let other = m.addProfile(name: "Other")
        listen(m, inUse: true, from: 0, to: 5)
        #expect(m.activeProfileID == call.id)
        m.switchProfile(other.id)
        m.updateSettings { $0.callProfileID = nil }
        listen(m, inUse: false, from: 6, to: 40)
        #expect(m.activeProfileID == other.id)
    }

    @Test func turningTheSettingOffDuringTheCallStillReturnsFromTheCallProfile() throws {
        let (m, home, call) = try model()
        listen(m, inUse: true, from: 0, to: 5)
        #expect(m.activeProfileID == call.id)
        m.updateSettings { $0.callProfileID = nil }
        listen(m, inUse: true, from: 6, to: 40)
        #expect(m.activeProfileID == home.id)
    }

    @Test func aCallThatEndedWhileTheAppWasQuitIsEndedAtTheNextReading() throws {
        let (m, home, call) = try model()
        m.switchProfile(call.id)
        m.restoreCallState("{\"before\":\"\(home.id.uuidString)\",\"call\":\"\(call.id.uuidString)\"}")
        m.observeMicrophone(inUse: false, at: t0)
        #expect(m.activeProfileID == home.id && m.profileBeforeCall == nil)
    }

    @Test func theCallStateIsStoredWhileTheCallLasts() throws {
        let (m, home, call) = try model()
        listen(m, inUse: true, from: 0, to: 5)
        #expect(m.profileBeforeCall == home.id && m.callProfileUsed == call.id)
    }
}
