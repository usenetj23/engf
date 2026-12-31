import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("IPC benchmark", .enabled(if: ProcessInfo.processInfo.environment["ENGF_BENCH"] == "1"), .serialized)
struct IPCBenchmark {
    static let apps: [AppIdentity] = (0..<60).map {
        AppIdentity(name: "Example App \($0)", bundleID: $0 % 2 == 0 ? "com.example.vendor\($0 % 20).app\($0)" : nil,
                    path: "/Applications/Example App \($0).app/Contents/MacOS/Example App \($0)",
                    signing: CodeSigning(kind: .developerID, signerName: "Developer ID Application: Example Vendor \($0 % 20) (TEAM\($0 % 20)XYZ1)",
                                         teamID: "TEAM\($0 % 20)XYZ1", cdhash: String(repeating: "ab", count: 20),
                                         identifier: "com.example.vendor\($0 % 20).app\($0)"))
    }

    static func opened(_ n: Int, at: Date) -> Connection {
        let endpoint = Endpoint(host: "edge\(n % 900).cdn\(n % 40).example.net", ip: "203.0.\(n % 250).\(n / 250 % 250 + 1)",
                                port: [443, 80, 53, 5223][n % 4], transport: n % 7 == 0 ? .udp : .tcp)
        let verdict = Verdict(action: n % 20 == 0 ? .deny : .allow, source: .modeDefault(.alert), reason: "Matched rule for Example App")
        return Connection(id: "flow-\(n)-\(UUID().uuidString)", app: apps[n % apps.count], endpoint: endpoint, state: .established,
                          bytesSent: 0, bytesReceived: 0, connectionCount: 1, firstSeen: at, lastSeen: at, isLive: true, verdict: verdict)
    }

    struct Mix { let name: String; let opened, traffic, closed, samples: Int }

    static func batch(_ mix: Mix, index: Int, open: inout [String], at: Date) -> [FilterIPC.Event] {
        var events: [FilterIPC.Event] = []
        events.reserveCapacity(mix.opened + mix.traffic + mix.closed + mix.samples)
        for k in 0..<mix.opened {
            let c = opened(index * mix.opened + k, at: at)
            open.append(c.id)
            events.append(.opened(c))
        }
        if open.count > 5_000 { open.removeFirst(open.count - 5_000) }
        for k in 0..<mix.traffic where !open.isEmpty {
            events.append(.traffic(id: open[(index * 31 + k * 17) % open.count], bytesSent: UInt64(k * 100), bytesReceived: UInt64(k * 1_400), at: at))
        }
        for k in 0..<mix.closed where !open.isEmpty {
            events.append(.closed(id: open[(index * 13 + k * 7) % open.count], at: at))
        }
        for k in 0..<mix.samples {
            events.append(.sample(app: apps[(index + k) % apps.count], bytesIn: UInt64(k * 1_000), bytesOut: UInt64(k * 90), at: at))
        }
        return events
    }

    static func ms(_ d: Duration) -> Double { Double(d.components.seconds) * 1_000 + Double(d.components.attoseconds) / 1e15 }

    @Test func eventPath() async throws {
        let mixes = [Mix(name: "normal (290 events/s)", opened: 4, traffic: 40, closed: 4, samples: 10),
                     Mix(name: "busy (2 500 events/s)", opened: 60, traffic: 300, closed: 60, samples: 80),
                     Mix(name: "burst (20 000 events/s)", opened: 2_000, traffic: 1_000, closed: 900, samples: 100)]
        print("IPCBenchmark, release, per 200 ms batch (median of batches):")
        for mix in mixes { try await run(mix) }
    }

    private func run(_ mix: Mix) async throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        let store = try Store(location: .memory)
        let clock = ContinuousClock()
        let outbox = FilterOutbox()
        var resolver = SampleIdentities.Resolver()
        var open: [String] = []
        var encode: [Double] = [], decode: [Double] = [], handle: [Double] = [], save: [Double] = [], bytes: [Int] = [], counts: [Int] = []
        let start = Date()
        let rounds = 60
        for index in 0..<rounds {
            let at = start.addingTimeInterval(Double(index) / 5)
            let events = Self.batch(mix, index: index, open: &open, at: at)
            var data = Data()
            encode.append(Self.ms(clock.measure {
                for event in events { outbox.add(event) }
                data = FilterIPC.encode(outbox.take(at: Double(index) * 2)) ?? Data()
            }))
            var decoded: [FilterIPC.Event] = []
            decode.append(Self.ms(clock.measure { decoded = FilterIPC.decode([FilterIPC.Event].self, from: data) ?? [] }))
            var changed: [Connection] = []
            handle.append(Self.ms(clock.measure {
                for event in decoded {
                    switch event {
                    case .opened(let c): m.handle(.opened(c))
                    case .traffic(let id, let s, let r, let at): m.handle(.traffic(id: id, bytesSent: s, bytesReceived: r, at: at))
                    case .closed(let id, let at): m.handle(.closed(id: id, at: at))
                    case .sample, .appSample: if let sample = resolver.resolve(event) { m.handle(sample) }
                    default: break
                    }
                }
                changed = m.dirtyFlowIDs.compactMap { m.flows[$0] }
                m.flushDirtyState()
                if index % 5 == 4 { m.refreshConnections() }
            }))
            let t0 = clock.now
            try await store.save(connections: changed)
            save.append(Self.ms(clock.now - t0))
            bytes.append(data.count)
            counts.append(decoded.count)
        }
        func median(_ v: [Double]) -> Double { v.sorted()[v.count / 2] }
        let events = Double(counts.reduce(0, +)) / Double(rounds)
        let wire = Double(bytes.reduce(0, +)) / Double(rounds)
        let (e, d, h, s) = (median(encode), median(decode), median(handle), median(save))
        print("  \(mix.name): \(Int(events)) events, \(Int(wire / 1_024)) KB (\(Int(wire / events)) B/event)")
        print(String(format: "    filter encode %.3f ms | app decode %.3f ms | model handle+flush (main) %.3f ms | store save %.3f ms", e, d, h, s))
        print(String(format: "    per event: encode %.2f us, decode %.2f us, handle %.2f us, save %.2f us; JSON share of app side %.0f%%, of app main+decode %.0f%%",
                     e / events * 1_000, d / events * 1_000, h / events * 1_000, s / events * 1_000,
                     d / (d + h + s) * 100, d / (d + h) * 100))
        print(String(format: "    CPU per second at this rate: filter encode %.1f ms, app decode %.1f ms, app main %.1f ms, store %.1f ms",
                     e * 5, d * 5, h * 5, s * 5))
    }
}
