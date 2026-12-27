import Foundation
import Testing
@testable import ENGFCore

@Suite("Which app connection holds the filter") struct ConnectionHolderTests {
    private final class Link {}
    private final class Slot {
        private var holder = ConnectionHolder()
        func register(_ link: Link, session: Int32) -> ConnectionHolder.Answer { holder.register(ObjectIdentifier(link), session: session) }
        func ended(_ link: Link) -> Bool { holder.ended(ObjectIdentifier(link)) }
        func holds(_ link: Link) -> Bool { holder.holds(ObjectIdentifier(link)) }
    }
    private let first = Link(), second = Link(), third = Link()

    @Test func theFirstToRegisterHoldsTheFilterAndRegisteringAgainChangesNothing() {
        let holder = Slot()
        #expect(!holder.holds(first))
        #expect(holder.register(first, session: 100) == .adopted)
        #expect(holder.register(first, session: 100) == .alreadyHeld)
        #expect(holder.holds(first))
    }

    @Test func anotherSessionIsRefusedWhileTheHolderLives() {
        let holder = Slot()
        _ = holder.register(first, session: 100)
        for _ in 0..<3 { #expect(holder.register(second, session: 200) == .refused) }
        #expect(holder.holds(first) && !holder.holds(second))
        #expect(!holder.ended(second))
        #expect(holder.holds(first))
    }

    @Test func theSameSessionTakesOverAndTheLateEndOfTheOldConnectionChangesNothing() {
        let holder = Slot()
        _ = holder.register(first, session: 100)
        #expect(holder.register(second, session: 100) == .adopted)
        #expect(!holder.holds(first))
        #expect(!holder.ended(first))
        #expect(holder.holds(second))
        #expect(holder.register(third, session: 200) == .refused)
    }

    @Test func aNonHolderIsNeverTheHolderSoSensitiveReadsAreRefused() {
        let holder = Slot()
        #expect(!holder.holds(first))
        _ = holder.register(first, session: 100)
        #expect(!holder.holds(second))
        _ = holder.register(second, session: 100)
        #expect(!holder.holds(first))
        _ = holder.ended(second)
        #expect(!holder.holds(first) && !holder.holds(second))
    }

    @Test func theNextOneIsAcceptedOnceTheHolderEnded() {
        let holder = Slot()
        _ = holder.register(first, session: 100)
        _ = holder.register(second, session: 200)
        #expect(holder.ended(first))
        #expect(!holder.holds(first) && !holder.holds(second))
        #expect(holder.register(second, session: 200) == .adopted)
        #expect(holder.register(first, session: 100) == .refused)
    }
}
