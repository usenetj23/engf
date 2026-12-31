import Foundation
import Testing
@testable import ENGFCore

@Suite("Updates of lists") struct ListUpdateTests {
    private func entries(_ texts: [String]) -> BlocklistEntries { BlocklistEntries(texts.map { BlocklistEntry(stored: $0, kind: .domain) }) }

    @Test func copiesAreComparedAsSets() {
        var numbers = SystemRandomNumberGenerator()
        for _ in 0..<200 {
            let pick = { (0..<Int.random(in: 0..<9, using: &numbers)).map { _ in "h\(Int.random(in: 0..<12, using: &numbers)).example" } }
            let new = Array(Set(pick())), old = Array(Set(pick()))
            #expect(entries(new).differs(from: entries(old)) == (Set(new) != Set(old)))
            let diff = BlocklistDiff(old: entries(old), new: entries(new))
            #expect(diff.added == Set(new).subtracting(old).sorted() && diff.removed == Set(old).subtracting(new).sorted(), "\(new) \(old)")
        }
    }

    @Test func dueTimesAreAsBefore() {
        let now = Date(timeIntervalSinceReferenceDate: 800_000_000)
        let ages: [TimeInterval?] = [nil, -1, 0, 3_599, 3_600, 7_199, 7_200, 604_799, 604_800, 1_209_600, 1_209_601, 3_000_000]
        for age in ages {
            for interval in [nil, 7_200, 1_000_000] as [TimeInterval?] {
                for error in [nil, "no answer"] as [String?] {
                    let url = URL(string: "https://lists.example/ads.txt")!
                    var list = Blocklist(name: "Ads", source: .remote(url: url), checkedAt: age.map { now.addingTimeInterval(-$0) }, lastError: error)
                    list.chosenInterval = interval
                    let wait = error == nil ? interval ?? BlocklistDownload.refreshInterval : BlocklistDownload.retryInterval
                    #expect(BlocklistDownload.isDue(list, now: now) == (age.map { $0 >= wait || $0 < 0 } ?? true))
                    let limit = max(2 * (interval ?? BlocklistDownload.refreshInterval), 14 * 86_400)
                    #expect(BlocklistDownload.isStale(list, now: now) == (error != nil || age.map { $0 > limit } ?? false))
                }
            }
        }
    }
}
