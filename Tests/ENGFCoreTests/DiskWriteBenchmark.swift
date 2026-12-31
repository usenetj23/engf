import Foundation
import Testing
@testable import ENGFCore

@Suite("Disk write benchmark", .enabled(if: ProcessInfo.processInfo.environment["ENGF_BENCH"] == "1"), .serialized)
struct DiskWriteBenchmark {
    static let frameBytes: UInt64 = 4_096 + 24

    static func run(live: Int, everySeconds: Int) async throws -> UInt64 {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("disk-bench-\(UUID().uuidString).sqlite")
        defer { for suffix in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: url.path + suffix) } }
        let store = try Store(location: .file(url))
        let now = Date()
        let history = StartupBenchmark.history(20_000, now: now).enumerated().map { i, c in
            Connection(id: "flow-\(i)", app: c.app, endpoint: c.endpoint, state: c.state, bytesSent: c.bytesSent, bytesReceived: c.bytesReceived,
                       firstSeen: c.firstSeen, isLive: false, verdict: c.verdict)
        }
        try await store.save(connections: history)
        let step = history.count / live
        var open = stride(from: 0, to: history.count, by: step).prefix(live).map { history[$0] }
        _ = try await store.checkpointedFrames()
        var frames: UInt64 = 0
        for second in stride(from: everySeconds, through: 600, by: everySeconds) {
            open = open.map { c in
                var c = c
                c.bytesSent &+= 300 * UInt64(everySeconds); c.bytesReceived &+= 8_000 * UInt64(everySeconds)
                c.isLive = true; c.state = .established; c.lastSeen = now.addingTimeInterval(Double(second))
                return c
            }
            try await store.save(connections: open)
            frames += UInt64(try await store.checkpointedFrames())
        }
        return frames * frameBytes
    }

    @Test func openConnectionCounters() async throws {
        for live in [40, 200] {
            let every5 = try await Self.run(live: live, everySeconds: 5)
            let every60 = try await Self.run(live: live, everySeconds: 60)
            print("DiskWriteBenchmark: \(live) open connections, 10 minutes: saved every 5 s \(every5 / 1_024) KB (\(every5 / 600 / 1_024) KB/s), every 60 s \(every60 / 1_024) KB (\(every60 / 600 / 1_024) KB/s)")
        }
    }
}

extension Store {
    func checkpointedFrames() throws -> Int {
        Int(try rawDatabase.query("PRAGMA wal_checkpoint(PASSIVE)", []) { $0.int(1) }.first ?? 0)
    }
}
