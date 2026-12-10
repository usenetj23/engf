import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Exact time span")
struct TimeSpanTests {
    private let start = Date(timeIntervalSince1970: 1_000_000)

    @Test("an exact span runs from the start of the first minute to the end of the last, whichever way round")
    func span() {
        let a = Date(timeIntervalSince1970: 600), b = Date(timeIntervalSince1970: 1200)

        let span = TimeSpan.interval(from: b, to: a)

        #expect(span.start == a)
        #expect(span.end == Date(timeIntervalSince1970: 1259))
    }

    @Test("a connection belongs to a span when its life touches it", arguments: [
        (0.0, 5.0, false), (0, 15, true), (12, 13, true), (18, 30, true), (25, 30, false),
    ])
    func overlap(first: Double, last: Double, expected: Bool) {
        let span = DateInterval(start: start.addingTimeInterval(10), end: start.addingTimeInterval(20))

        #expect(TimeSpan.touches(span, first: start.addingTimeInterval(first), last: start.addingTimeInterval(last)) == expected)
    }
}
