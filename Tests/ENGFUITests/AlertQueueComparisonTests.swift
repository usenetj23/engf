import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("The alert queue in the library as in Swift") struct AlertQueueComparisonTests {
    @Test func randomEventsHaveOneResult() {
        for seed in UInt64(1)...60 {
            var numbers = SeededNumbers(state: seed)
            let capacity = 1 + numbers.below(9), new = AlertQueue(capacity: capacity), old = ReferenceAlertQueue(capacity: capacity)
            var (full, fullBefore): ([UUID], [UUID]) = ([], [])
            new.onOverflow = { full.append($0.id) }
            old.onOverflow = { fullBefore.append($0.id) }
            var known: [PendingAlert] = []
            for _ in 0..<300 {
                let one = known.isEmpty ? nil : known[numbers.below(known.count)]
                switch (numbers.below(12), one) {
                case (0..<5, _), (_, nil):
                    let endpoint = Endpoint(host: "h\(numbers.below(12)).example", ip: "203.0.113.1", port: 443, transport: .tcp)
                    let alert = PendingAlert(app: T.slack, endpoint: endpoint, attemptCount: numbers.below(4))
                    known.append(alert)
                    new.enqueue(alert); old.enqueue(alert)
                case (5, let one?): new.enqueue(one); old.enqueue(one)
                case (6, let one?), (7, let one?): #expect(new.resolve(one) == old.resolve(one))
                case (8, let one?): new.withdraw(id: one.id); old.withdraw(id: one.id)
                case (9, let one?): new.show(one.id); old.show(one.id)
                case (10, let one?):
                    let isSame: (PendingAlert) -> Bool = { $0.endpoint.host == one.endpoint.host }
                    #expect(new.resolveAll(where: isSame) == old.resolveAll(where: isSame))
                default: if numbers.below(2) == 0 { new.showNext(); old.showNext() } else { new.showPrevious(); old.showPrevious() }
                }
                #expect(new.alerts == old.alerts && new.currentIndex == old.currentIndex && new.current == old.current && full == fullBefore, "\(seed)")
            }
        }
    }
}
