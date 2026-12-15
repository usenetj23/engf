import Foundation
import Testing
@testable import ENGFCore

@Suite("Following the log from the command line") struct LogStreamTests {
    private func entry(_ n: Int) -> Connection {
        Connection(app: AppIdentity(name: "App", bundleID: "com.example.app", path: "/Applications/App.app", signing: CodeSigning(kind: .adHoc)),
                   endpoint: Endpoint(host: "h\(n).example", ip: "192.0.2.7", port: 443, transport: .tcp),
                   verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    private func append(_ store: Store, _ count: Int, from start: Int = 0) async throws {
        try await store.append(log: (start..<start + count).map { LogEntry(entry($0)) })
    }

    @Test func anEmptyLogGivesTheHeaderOnceAndTheFirstEntryIsNotSkipped() async throws {
        let store = try Store(location: .memory)
        let first = try await LogStream.poll(store: store, after: LogStream.start)
        #expect(first.csv.hasPrefix("time,") && first.cursor == 0)
        let quiet = try await LogStream.poll(store: store, after: first.cursor)
        #expect(quiet.csv.isEmpty && quiet.cursor == 0)
        try await append(store, 1)
        let next = try await LogStream.poll(store: store, after: quiet.cursor)
        #expect(next.csv.contains("h0.example") && !next.csv.hasPrefix("time,") && next.cursor == 1)
    }

    @Test func aFirstRequestStartsAtThePresent() async throws {
        let store = try Store(location: .memory)
        try await append(store, 3)
        let first = try await LogStream.poll(store: store, after: LogStream.start)
        #expect(!first.csv.contains("example") && first.cursor == 3)
    }

    @Test func clearingTheHistoryStartsTheStreamOver() async throws {
        let store = try Store(location: .memory)
        try await append(store, 5)
        let cursor = try await LogStream.poll(store: store, after: LogStream.start).cursor
        try await store.clearHistory()
        try await append(store, 2, from: 10)
        let next = try await LogStream.poll(store: store, after: cursor)
        #expect(next.csv.contains("h10.example") && next.csv.contains("h11.example") && next.cursor == 2)
    }

    @Test func moreEntriesThanALimitAreSentInPiecesWithoutLoss() async throws {
        let store = try Store(location: .memory)
        try await append(store, 2_500)
        var seen = 0, cursor: Int64 = 0
        for _ in 0..<10 {
            let piece = try await LogStream.poll(store: store, after: cursor, limit: 1_200)
            seen += piece.csv.components(separatedBy: ".example,").count - 1
            if piece.cursor == cursor { break }
            cursor = piece.cursor
        }
        #expect(seen == 2_500 && cursor == 2_500)
    }
}
