import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Alert queue") struct AlertQueueTests {
    private func alert(_ host: String, port: UInt16 = 443, attempts: Int = 1) -> PendingAlert {
        PendingAlert(app: T.slack, endpoint: Endpoint(host: host, ip: "203.0.113.1", port: port, transport: .tcp), attemptCount: attempts)
    }

    @Test func duplicatesFoldIntoTheFirstAndAreAnsweredWithIt() {
        let queue = AlertQueue()
        let first = alert("a.example"), again = alert("a.example", attempts: 2), other = alert("b.example")
        queue.enqueue(first); queue.enqueue(again); queue.enqueue(other); queue.enqueue(first)
        #expect(queue.alerts.map(\.id) == [first.id, other.id] && queue.alerts[0].attemptCount == 3)
        #expect(queue.resolve(first).map(\.id) == [first.id, again.id])
        #expect(queue.alerts.map(\.id) == [other.id] && queue.resolve(first).isEmpty)
        queue.enqueue(first)
        #expect(queue.alerts.count == 2)
    }

    @Test func answeringOneFoldedDuplicateLeavesThePrimary() {
        let queue = AlertQueue()
        let first = alert("a.example"), again = alert("a.example")
        queue.enqueue(first); queue.enqueue(again)
        #expect(queue.resolve(again).map(\.id) == [again.id])
        #expect(queue.alerts.map(\.id) == [first.id] && queue.alerts[0].attemptCount == 1)
        #expect(queue.resolve(first).map(\.id) == [first.id])
    }

    @Test func aFullQueueOverflows() {
        let queue = AlertQueue(capacity: 1)
        var overflowed: [UUID] = []
        queue.onOverflow = { overflowed.append($0.id) }
        let first = alert("a.example"), second = alert("b.example"), folded = alert("a.example")
        queue.enqueue(first); queue.enqueue(second); queue.enqueue(folded)
        #expect(overflowed == [second.id] && queue.alerts.count == 1 && queue.alerts[0].attemptCount == 2)
    }

    @Test func withdrawingHandsThePlaceToTheOldestDuplicate() {
        let queue = AlertQueue()
        let first = alert("a.example"), second = alert("a.example"), third = alert("a.example")
        queue.enqueue(first); queue.enqueue(second); queue.enqueue(third)
        queue.withdraw(id: first.id)
        #expect(queue.alerts.map(\.id) == [second.id] && queue.alerts[0].attemptCount == 2)
        #expect(queue.resolve(second).map(\.id) == [second.id, third.id])
        queue.enqueue(first)
        #expect(queue.alerts.map(\.id) == [first.id])
        queue.withdraw(id: first.id)
        #expect(queue.alerts.isEmpty)
        let a = alert("c.example"), b = alert("c.example")
        queue.enqueue(a); queue.enqueue(b)
        queue.withdraw(id: b.id)
        #expect(queue.alerts.map(\.id) == [a.id] && queue.resolve(a).map(\.id) == [a.id])
    }

    @Test func theCurrentAlertStaysOnScreenWhileOthersGo() {
        let queue = AlertQueue()
        let alerts = ["a", "b", "c", "d"].map { alert("\($0).example") }
        alerts.forEach(queue.enqueue)
        queue.show(alerts[2].id)
        #expect(queue.current?.id == alerts[2].id)
        queue.resolve(alerts[0])
        #expect(queue.currentIndex == 1 && queue.current?.id == alerts[2].id)
        queue.showNext(); queue.showNext()
        #expect(queue.current?.id == alerts[3].id)
        queue.resolve(alerts[3])
        #expect(queue.current?.id == alerts[2].id)
        queue.showPrevious(); queue.showPrevious()
        #expect(queue.currentIndex == 0)
        #expect(queue.resolveAll { $0.endpoint.host == "b.example" }.map(\.id) == [alerts[1].id])
        queue.resolve(alerts[2])
        #expect(queue.currentIndex == 0 && queue.current == nil)
    }
}
