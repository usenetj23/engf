import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("History benchmark", .enabled(if: ProcessInfo.processInfo.environment["ENGF_BENCH"] == "1"), .serialized)
struct HistoryBenchmark {
    static let size = 100_000

    static func history(now: Date) -> ConnectionList {
        let apps = (0..<200).map {
            AppIdentity(name: "App\($0)", bundleID: "com.example.app\($0)", path: "/Applications/App\($0).app/Contents/MacOS/App\($0)",
                        signing: .developer("Example \($0 % 20)", team: "TEAM\($0 % 20)"))
        }
        let countries = [("US", "United States", "Ashburn"), ("DE", "Germany", "Frankfurt"), ("IE", "Ireland", "Dublin"),
                         ("NL", "Netherlands", "Amsterdam"), ("JP", "Japan", "Tokyo")]
        let span = 90.0 * 86_400
        let list = (0..<size).map { i -> Connection in
            let ago = span * Double(i) / Double(size)
            let local = i % 10 == 0, deny = i % 20 == 0
            let place = countries[i % countries.count]
            let ip = local ? "192.168.1.\(i % 250 + 1)" : "203.0.\(i % 250).\(i / 250 % 250 + 1)"
            let geo = local ? nil : GeoLocation(city: place.2, country: place.1, countryCode: place.0, latitude: 10, longitude: 20)
            var endpoint = Endpoint(host: local ? nil : "h\(i % 5_000).svc\(i % 300).example", ip: ip, port: [443, 80, 53, 5223][i % 4],
                                    transport: i % 7 == 0 ? .udp : .tcp, geo: geo)
            endpoint.onLocalSubnet = local
            let verdict = Verdict(action: deny ? .deny : .allow, source: .modeDefault(.alert), reason: "test")
            let at = now.addingTimeInterval(-ago)
            return Connection(id: "c\(i)", app: apps[i % apps.count], endpoint: endpoint, state: deny ? .blocked : .established,
                              bytesSent: UInt64(i % 9_000), bytesReceived: UInt64(i % 90_000), connectionCount: 1 + i % 3,
                              firstSeen: at, lastSeen: at, isLive: i % 20 == 1, verdict: verdict)
        }
        return ConnectionList(list)
    }

    static func model(_ list: ConnectionList) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.connections = list
        return m
    }

    static func heapMB() -> Double {
        var stats = malloc_statistics_t()
        malloc_zone_statistics(nil, &stats)
        return Double(stats.size_in_use) / 1_048_576
    }

    static func footprintMB() -> Double {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let status = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
        }
        return status == KERN_SUCCESS ? Double(info.phys_footprint) / 1_048_576 : 0
    }

    static func time(_ runs: Int = 15, _ body: () -> Void) -> Double {
        body()
        var times: [Double] = []
        for _ in 0..<runs {
            let start = ContinuousClock.now
            body()
            let d = ContinuousClock.now - start
            times.append(Double(d.components.seconds) * 1_000 + Double(d.components.attoseconds) / 1e15)
        }
        return times.sorted()[times.count / 2]
    }

    @Test func questionsOverTheWholeHistory() throws {
        let now = Date()
        let m = try Self.model(Self.history(now: now))
        var results: [(String, Double)] = []
        func note(_ name: String, _ ms: Double) { results.append((name, ms)) }
        var sink = 0
        for range in [TrafficRange.h1, .h24, .d7, .d30] {
            m.monitorRange = range
            note("connectionCount \(range.label)", Self.time { sink &+= m.connectionCount })
            note("monitorSummary \(range.label)", Self.time { sink &+= m.monitorSummary.count })
        }
        note("live count, filter (before)", Self.time { sink &+= m.connections.filter(\.isLive).count })
        note("live count, count(where:) (after)", Self.time { sink &+= m.connections.count(where: \.isLive) })
        m.monitorRange = .d30
        m.searchText = "app:App1"
        note("narrowedList d30 search app", Self.time { sink &+= m.narrowedList(.d30, by: m.narrowing(search: m.searchText)).count })
        m.searchText = ""
        for field in [ConnectionQuery.Field.app, .host, .country, .ip] {
            note("searchValues \(field)", Self.time(5) {
                m.searchValueCache.removeAll()
                sink &+= m.searchCompletions(for: "\(field.rawValue):", in: [field]).count
            })
        }
        note("LAN peers (refreshLANDevices scan)", Self.time {
            sink &+= m.connections.compactMap { $0.endpoint.onLocalSubnet == true ? $0.endpoint.ip : nil }.count
        })
        searchEverySecond(m, now: now, note: note, sink: &sink)
        print("HistoryBenchmark \(Self.size) connections, release, median ms:")
        for (name, ms) in results { print(String(format: "  %-40@ %8.3f", name as NSString, ms)) }
        #expect(sink != 0)
    }

    private func searchEverySecond(_ m: AppModel, now: Date, note: (String, Double) -> Void, sink: inout Int) {
        let store = ConnectionStore()
        for c in Self.history(now: now) { store[c.id] = c }
        guard var list = store.refreshedList() else { return }
        m.connections = list
        m.searchHistory.removeAll()
        let changing = Array(list.prefix(5_000))
        var second = 0
        func tick() {
            for i in 0..<300 {
                var c = changing[(second * 300 + i) % changing.count]
                c.bytesReceived &+= UInt64(second)
                c.isLive.toggle()
                store[c.id] = c
            }
            second += 1
            list = store.refreshedList() ?? list
            m.connections = list
            m.searchHistory.keep(only: list)
        }
        let span = m.connectionsSince(now.addingTimeInterval(-30 * 86_400))
        for text in ["app:App1", "example", "country:de -state:live", "host:svc12.example OR ip:203.0.7.0/24"] {
            let query = ConnectionQuery.parse(text)
            for _ in 0..<30 { sink &+= m.searched(m.connections, by: query).count }
            note("search d30 \"\(text)\" before", Self.time(9) { sink &+= span.narrowed(m.searchMatcher(query)).count })
            note("search d30 \"\(text)\" after, warm", Self.time(9) { sink &+= m.searched(span, by: query).count })
            note("second: tick + search before", Self.time(9) { tick(); sink &+= m.connections.narrowed(m.searchMatcher(query)).count })
            note("second: tick + search after", Self.time(9) { tick(); sink &+= m.searched(m.connections, by: query).count })
            note("second: tick alone", Self.time(9) { tick() })
        }
        m.searchHistory.removeAll()
        let query = ConnectionQuery.parse("example")
        note("search all, before", Self.time(5) { sink &+= m.connections.narrowed(m.searchMatcher(query)).count })
        note("search all, after, cold (first keystroke)", Self.time(5) { m.searchHistory.removeAll(); sink &+= m.searched(m.connections, by: query).count })
        m.searchHistory.removeAll()
        var keystrokes: [Double] = []
        for _ in 0..<16 {
            let start = ContinuousClock.now
            sink &+= m.searched(m.connections, by: query).count
            let d = ContinuousClock.now - start
            keystrokes.append(Double(d.components.seconds) * 1_000 + Double(d.components.attoseconds) / 1e15)
        }
        print("  searches after a cold start, ms:", keystrokes.map { String(format: "%.1f", $0) }.joined(separator: " "))
        m.searchHistory.removeAll()
        let before = Self.heapMB()
        for _ in 0..<40 { sink &+= m.searched(m.connections, by: query).count }
        print(String(format: "  memory of the search history, %d connections: %.1f MB in use", m.searchHistory.count, Self.heapMB() - before))
    }
}
