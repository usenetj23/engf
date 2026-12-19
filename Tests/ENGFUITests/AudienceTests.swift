import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Updates while nobody looks") struct AudienceTests {
    @Test func theScreenComesFirstThenTheWindows() {
        #expect(Audience.current(isScreenOff: true, hasWindowOnScreen: true) == .nobody)
        #expect(Audience.current(isScreenOff: false, hasWindowOnScreen: true) == .window)
        #expect(Audience.current(isScreenOff: false, hasWindowOnScreen: false) == .menuBar)
    }

    @Test func aWindowBelowOneOfItsSizeIsCovered() {
        let own = StackedWindow(number: 1, owner: 10, frame: CGRect(x: 100, y: 100, width: 800, height: 600))
        let same = StackedWindow(number: 2, owner: 20, frame: own.frame)
        func covers(_ change: (inout StackedWindow) -> Void = { _ in }) -> Bool {
            var other = same
            change(&other)
            return StackedWindow.isCovered(1, in: [other, own])
        }
        #expect(covers() && covers { $0.frame = $0.frame.insetBy(dx: -10, dy: 0) })
        #expect(!covers { $0.frame = $0.frame.insetBy(dx: -40, dy: -40) })
        #expect(!StackedWindow.isCovered(1, in: [own, same]) && !StackedWindow.isCovered(3, in: [same, own]))
        #expect(!covers { $0.frame.size.width = 500 } && !covers { $0.owner = 10 } && !covers { $0.alpha = 0.9 })
        #expect(!covers { $0.layer = 25 })
    }

    @Test func theMenuBarItemIsTheWindowInTheMenuBarStrip() {
        let screen = CGRect(x: 0, y: 0, width: 1_728, height: 1_117)
        #expect(Audience.isMenuBarItem(CGRect(x: 1_400, y: 1_080, width: 40, height: 37), on: screen, thickness: 37))
        #expect(!Audience.isMenuBarItem(CGRect(x: 1_300, y: 400, width: 340, height: 680), on: screen, thickness: 37))
        #expect(!Audience.isMenuBarItem(CGRect(x: 0, y: 0, width: 1_728, height: 1_080), on: screen, thickness: 37))
        #expect(!Audience.isMenuBarItem(CGRect(x: 200, y: 100, width: 40, height: 30), on: screen, thickness: 37))
    }

    @Test func unseenWindowsAreUpdatedEveryTenSecondsAndAtOnceWhenShownAgain() {
        let m = AppModel.preview
        var seen = Audience.nobody
        m.currentAudience = { seen }
        m.secondTick(1)
        let before = m.connections.count
        for n in 2...9 {
            m.handle(.opened(T.flow(T.slack, host: "h\(n).example", ip: "203.0.113.\(n)")))
            m.secondTick(n)
        }
        #expect(m.flows.count == before + 8 && m.connections.count == before && m.shownAgain == 0)
        m.secondTick(10)
        #expect(m.connections.count == before + 8)

        m.handle(.opened(T.flow(T.slack, host: "last.example", ip: "203.0.113.77")))
        m.secondTick(11)
        #expect(m.connections.count == before + 8)
        seen = .window
        m.updateAudience()
        #expect(m.connections.count == before + 9 && m.shownAgain == 1)
        m.updateAudience()
        #expect(m.shownAgain == 1)
    }

    @Test func blockedConnectionsReachTheMenuBarAtOnce() {
        let m = AppModel.preview
        m.updateSettings { $0.menuBarItem.blocked = true }
        m.currentAudience = { .menuBar }
        m.secondTick(1)
        let before = m.deniedCount(last: 300)
        m.handle(.opened(T.flow(T.slack, host: "ads.example", ip: "203.0.113.5", action: .deny)))
        m.secondTick(2)
        #expect(m.deniedCount(last: 300) == before + 1)
    }

    @Test(arguments: [Audience.window, .nobody]) func bytesOfUnseenSecondsAreAllCounted(_ who: Audience) {
        let m = AppModel.preview
        m.secondTick(1)
        let before = m.ledger.totals(.h1, appID: nil, now: Date()).bytesIn
        m.currentAudience = { who }
        for n in 2...8 {
            m.handle(TrafficSampleEvent(app: T.slack, at: Date(), bytesIn: 1000, bytesOut: 0))
            m.secondTick(n)
        }
        #expect(m.ledger.totals(.h1, appID: nil, now: Date()).bytesIn == before + 7000)
    }
}
