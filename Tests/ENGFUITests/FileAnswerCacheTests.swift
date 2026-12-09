import Foundation
import Testing
@testable import ENGFUI

@MainActor
@Suite("Answers remembered per file") struct FileAnswerCacheTests {
    private let file = FileManager.default.temporaryDirectory.appendingPathComponent("engf-cache-\(UUID().uuidString)")

    init() throws { try Data("one".utf8).write(to: file) }

    @Test func anUnchangedFileIsAskedAboutOnce() {
        let cache = FileAnswerCache<Int>()
        var calls = 0
        for _ in 0..<5 { _ = cache.answer(for: file.path) { _ in calls += 1; return calls } }
        #expect(calls == 1)
    }

    @Test func aChangedFileIsAskedAboutAgain() throws {
        let cache = FileAnswerCache<Int>()
        var calls = 0
        _ = cache.answer(for: file.path) { _ in calls += 1; return calls }
        try Data("longer than before".utf8).write(to: file, options: .atomic)
        #expect(cache.answer(for: file.path) { _ in calls += 1; return calls } == 2)
    }

    @Test func aMissingFileIsAskedEveryTime() {
        let cache = FileAnswerCache<Int>()
        var calls = 0
        for _ in 0..<2 { _ = cache.answer(for: file.path + ".gone") { _ in calls += 1; return calls } }
        #expect(calls == 2)
    }
}
