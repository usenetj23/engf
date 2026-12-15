import Foundation
import Testing
@testable import ENGFUI

@MainActor
@Suite("Background file answers") struct BackgroundFileAnswersTests {
    private func file() throws -> String {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("engf-answer-\(UUID().uuidString)")
        try Data("one".utf8).write(to: url)
        return url.path
    }

    @Test func worksOffTheMainThreadThenAnswersFromMemory() async throws {
        let path = try file()
        defer { try? FileManager.default.removeItem(atPath: path) }
        let cache = BackgroundFileAnswers<Bool> { _ in !Thread.isMainThread }
        var learned = 0
        cache.learned = { learned += 1 }

        #expect(cache.answer(for: path) == nil)
        #expect(cache.answer(for: path) == nil)
        while learned == 0 { await Task.yield() }
        #expect(cache.answer(for: path) == true)
        #expect(learned == 1)
    }

    @Test func aChangedFileIsWorkedOutAgain() async throws {
        let path = try file()
        defer { try? FileManager.default.removeItem(atPath: path) }
        let cache = BackgroundFileAnswers<Int> { (try? Data(contentsOf: URL(fileURLWithPath: $0)).count) ?? -1 }
        var learned = 0
        cache.learned = { learned += 1 }
        _ = cache.answer(for: path)
        while learned < 1 { await Task.yield() }
        #expect(cache.answer(for: path) == 3)

        try Data("three".utf8).write(to: URL(fileURLWithPath: path))
        #expect(cache.answer(for: path) == nil)
        while learned < 2 { await Task.yield() }
        #expect(cache.answer(for: path) == 5)
        #expect(cache.answer(for: "/no/such/file") == nil)
    }

    @Test func manySignalsInOneTurnRunOnce() async {
        var runs = 0
        let coalesced = Coalesced { runs += 1 }
        for _ in 0..<10 { coalesced.signal() }
        #expect(runs == 0)
        while runs == 0 { await Task.yield() }
        for _ in 0..<5 { await Task.yield() }
        #expect(runs == 1)
        coalesced.signal()
        while runs == 1 { await Task.yield() }
        #expect(runs == 2)
    }
}
