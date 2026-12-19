import Foundation
import Testing
@testable import ENGFCore

@Suite("Startup benchmark", .enabled(if: ProcessInfo.processInfo.environment["ENGF_BENCH"] == "1"), .serialized)
struct StartupBenchmark {
    static func footprint() -> (now: Double, peak: Double) {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let status = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
        }
        guard status == KERN_SUCCESS else { return (0, 0) }
        return (Double(info.phys_footprint) / 1_048_576, Double(info.ledger_phys_footprint_peak) / 1_048_576)
    }

    static func history(_ size: Int, now: Date) -> [Connection] {
        let apps = (0..<200).map {
            AppIdentity(name: "App\($0)", bundleID: "com.example.app\($0)", path: "/Applications/App\($0).app/Contents/MacOS/App\($0)",
                        signing: .developer("Example \($0 % 20)", team: "TEAM\($0 % 20)"))
        }
        let span = 90.0 * 86_400
        return (0..<size).map { i in
            let local = i % 10 == 0
            let geo = local ? nil : GeoLocation(city: "Frankfurt", country: "Germany", countryCode: "DE", latitude: 10, longitude: 20)
            let endpoint = Endpoint(host: local ? nil : "h\(i % 5_000).svc\(i % 300).example", ip: local ? "192.168.1.\(i % 250 + 1)" : "203.0.\(i % 250).\(i / 250 % 250 + 1)",
                                    port: [443, 80, 53, 5223][i % 4], transport: i % 7 == 0 ? .udp : .tcp, geo: geo)
            let seen = now.addingTimeInterval(-span * Double(i) / Double(size))
            return Connection(app: apps[i % apps.count], endpoint: endpoint, state: .closed, bytesSent: UInt64(i % 9_000), bytesReceived: UInt64(i % 70_000),
                              firstSeen: seen, isLive: false, verdict: Verdict(action: i % 20 == 0 ? .deny : .allow, source: .modeDefault(.alert), reason: i % 20 == 0 ? "Blocklist" : "Rule"))
        }
    }

    static func measure(_ label: String, _ url: URL) async throws {
        var times: [Double] = []
        var count = 0
        let before = footprint()
        var held = 0.0
        for run in 0..<5 {
            let store = try Store(location: .file(url))
            let start = ContinuousClock.now
            let snapshot = try await store.loadSnapshot()
            let took = ContinuousClock.now - start
            times.append(Double(took.components.seconds) * 1_000 + Double(took.components.attoseconds) / 1e15)
            count = snapshot.connections.count
            if run == 0 { held = footprint().now - before.now }
        }
        var history: [Double] = []
        for _ in 0..<5 {
            let store = try Store(location: .file(url))
            let start = ContinuousClock.now
            _ = try await store.loadConnections(since: .distantPast)
            let took = ContinuousClock.now - start
            history.append(Double(took.components.seconds) * 1_000 + Double(took.components.attoseconds) / 1e15)
        }
        print("StartupBenchmark \(label): history alone median \(String(format: "%.1f", history.sorted()[2])) ms")
        let median = times.sorted()[times.count / 2]
        print("StartupBenchmark \(label): \(count) connections, load median \(String(format: "%.1f", median)) ms, held after load +\(String(format: "%.1f", held)) MB, peak \(String(format: "%.1f", footprint().peak)) MB")
    }

    @Test func generatedHistory() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("startup-bench-\(UUID().uuidString).sqlite")
        defer { for suffix in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: url.path + suffix) } }
        let store = try Store(location: .file(url))
        let list = Self.history(100_000, now: Date())
        try await store.save(connections: list)
        try await Self.measure("generated", url)
    }

    @Test func realDatabaseCopy() async throws {
        guard let path = ProcessInfo.processInfo.environment["ENGF_BENCH_DB"] else { return }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("startup-bench-real-\(UUID().uuidString).sqlite")
        defer { for suffix in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: url.path + suffix) } }
        try FileManager.default.copyItem(atPath: path, toPath: url.path)
        let clock = ContinuousClock()
        var store: Store?
        let opening = try clock.measure { store = try Store(location: .file(url)) }
        let upgraded = try #require(store)
        let fromJSON = try await clock.measure { _ = try await upgraded.loadSnapshot() }
        let fromJSONAgain = try await clock.measure { _ = try await upgraded.loadSnapshot() }
        let historyFromJSON = try await clock.measure { _ = try await upgraded.loadConnections(since: .distantPast) }
        print("StartupBenchmark real copy: second load from JSON \(fromJSONAgain), history alone from JSON \(historyFromJSON)")
        var filled = 0
        let filling = try await clock.measure { filled = try await upgraded.fillConnectionColumns() }
        print("StartupBenchmark real copy: open and migrate \(opening), first load from JSON \(fromJSON), filled \(filled) rows in \(filling)")
        store = nil
        try await Self.measure("real copy", url)
    }
}
