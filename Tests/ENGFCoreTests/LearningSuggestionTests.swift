import Testing
@testable import ENGFCore

@Suite("Learning review suggestions") struct LearningSuggestionTests {
    private let trackers = TrackerCatalog(version: 1, trackers: [
        .init(name: "Pixel", company: "Adco", category: .advertising, domains: ["ads.example"]),
        .init(name: "Push", company: "Pushco", category: .advertising, domains: ["push.example"], isNeeded: true),
    ])

    private func server(_ name: String) -> LearningSuggestion.Server { .init(matcher: .domain(name), host: name) }

    @Test func aVerifiedAppIsOfferedItsServersWithoutTrackers() {
        let s = LearningSuggestion.suggest(signing: .developer("Chat Inc"), servers: [server("chat.example"), server("ads.example")],
                                           trackers: trackers)
        #expect(s.advice == .allowServers(except: [.domain("ads.example")]))
        #expect(s.reason == "Signed by Chat Inc. Left out, known trackers: Pixel (Adco).")
    }

    @Test func withoutTrackersAllServersAreOffered() {
        let s = LearningSuggestion.suggest(signing: .apple, servers: [server("chat.example"), server("push.example")], trackers: trackers)
        #expect(s.advice == .allowServers(except: []))
        #expect(s.reason == "Apple system software, no known trackers among its servers.")
    }

    @Test func unsignedOnlyTrackersOrNoNamesKeepAsking() {
        #expect(LearningSuggestion.suggest(signing: .adHoc, servers: [server("chat.example")], trackers: trackers).advice == .ask)
        #expect(LearningSuggestion.suggest(signing: .developer("Chat Inc"), servers: [server("ads.example")], trackers: trackers).advice == .ask)
        #expect(LearningSuggestion.suggest(signing: .developer("Chat Inc"), servers: [], trackers: trackers).advice == .ask)
    }

    @Test func reasonsHaveNoDashesOrBullets() {
        let all = [LearningSuggestion.suggest(signing: .adHoc, servers: [], trackers: trackers),
                   LearningSuggestion.suggest(signing: .developer("X"), servers: [], trackers: trackers),
                   LearningSuggestion.suggest(signing: .developer("X"), servers: [server("ads.example")], trackers: trackers),
                   LearningSuggestion.suggest(signing: .developer("X"), servers: [server("a.example"), server("ads.example")], trackers: trackers)]
        for s in all { #expect(!s.reason.contains { "\u{2014}\u{2013}\u{00B7}\u{2022}".contains($0) }) }
    }
}
