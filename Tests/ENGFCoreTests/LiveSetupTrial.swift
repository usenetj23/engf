import Foundation
import Testing
@testable import ENGFCore

@Suite("The setup in the library on a copy of a real store", .serialized) struct LiveSetupTrial {
    private static let copy = ProcessInfo.processInfo.environment["ENGF_HISTORY_TRIAL"]

    private struct Lists: Equatable {
        var schedules: [Schedule], portGroups: [PortGroup], hostGroups: [HostGroup], appGroups: [AppGroup]
    }

    private static func read(_ store: Store, appGroups: [AppGroup]? = nil) async throws -> Lists {
        func setting<T: Decodable>(_ key: String) async throws -> [T] {
            guard let text = try await store.setting(key), !text.isEmpty else { return [] }
            return try JSONDecoder().decode([T].self, from: Data(text.utf8))
        }
        return Lists(schedules: try await setting(StoreKey.schedules), portGroups: try await setting(StoreKey.portGroups),
                     hostGroups: try await setting(StoreKey.hostGroups), appGroups: try await rows(appGroups, store))
    }

    private static func rows(_ known: [AppGroup]?, _ store: Store) async throws -> [AppGroup] {
        if let known { return known }
        return try await store.loadConfiguration().appGroups.sorted { $0.id.uuidString < $1.id.uuidString }
    }

    @Test(.enabled(if: copy != nil)) func editsOfACopyAreSavedAsTheyAreShown() async throws {
        let path = try #require(Self.copy), store = try Store(location: .file(URL(fileURLWithPath: path)))
        let start = try await Self.read(store), rules = try await store.loadConfiguration().rules
        let setup = LiveSetup()
        #expect(setup.load(.schedules, Data((try await store.setting(StoreKey.schedules) ?? "[]").utf8)) == .done)
        #expect(setup.load(.portGroups, Data((try await store.setting(StoreKey.portGroups) ?? "[]").utf8)) == .done)
        #expect(setup.load(.hostGroups, Data((try await store.setting(StoreKey.hostGroups) ?? "[]").utf8)) == .done)
        #expect(setup.load(.appGroups, try JSONEncoder().encode(start.appGroups)) == .done)
        #expect(setup.isShown(as: start.schedules) && setup.isShown(as: start.portGroups) && setup.isShown(as: start.appGroups) && setup.isShown(as: start.hostGroups), "read alike")
        #expect(try setup.unwritten() == nil)

        var shown = start, saves = 0, times: [Duration] = []
        let clock = ContinuousClock()
        func run(_ commands: [LiveSetup.Command]) async throws {
            let begun = clock.now
            guard case .done(let changes, _, _) = try setup.run(commands, mayLoosen: { true }) else { Issue.record("refused"); return }
            changes.schedules?.apply(to: &shown.schedules); changes.portGroups?.apply(to: &shown.portGroups); changes.appGroups?.apply(to: &shown.appGroups)
            changes.hostGroups?.apply(to: &shown.hostGroups)
            let unwritten = try setup.unwritten()
            times.append(clock.now - begun)
            guard let waiting = unwritten else { return }
            if let text = waiting.settings[.schedules] { try await store.setSetting(StoreKey.schedules, text); saves += 1 }
            if let text = waiting.settings[.portGroups] { try await store.setSetting(StoreKey.portGroups, text); saves += 1 }
            if let text = waiting.settings[.hostGroups] { try await store.setSetting(StoreKey.hostGroups, text); saves += 1 }
            if !waiting.appGroups.isEmpty || !waiting.deletedAppGroups.isEmpty { try await store.save(appGroups: waiting.appGroups, deleting: waiting.deletedAppGroups); saves += 1 }
            for kind in LiveSetup.Kind.allCases { setup.written(kind, waiting.revision) }
            #expect(try setup.unwritten() == nil)
            var sorted = shown
            sorted.appGroups.sort { $0.id.uuidString < $1.id.uuidString }
            #expect(try await Self.read(store, appGroups: changes.appGroups == nil ? sorted.appGroups : nil) == sorted)
        }
        let none = LiveSetup.Uses(rules: 0)
        for number in 0..<50 {
            let schedule = Schedule(name: "Trial \(number)"), ports = PortGroup(name: "Trial \(number)", entries: ["443", "tcp:22"]), group = AppGroup(name: "Trial \(number)")
            let servers = HostGroup(name: "Trial \(number)", entries: ["a.example", "10.0.0.0/8"])
            try await run([.add(servers, none)])
            for _ in 0..<2 { if var one = shown.hostGroups.randomElement() { one.name += "é"; if one.kind == .group { one.entries.append("t\(number).example") }; try await run([.change(one)]) } }
            try await run([.delete(.hostGroups, servers.id, none)])
            try await run([.add(schedule, none)]); try await run([.add(ports, none)]); try await run([.add(group, none)])
            if var one = shown.schedules.randomElement() { one.name += "é"; try await run([.change(one)]) }
            if var one = shown.portGroups.randomElement() { one.entries.append("8443"); one.name += "x"; try await run([.change(one)]) }
            if var one = shown.appGroups.randomElement() { one.name += "日"; try await run([.change(one)]) }
            try await run([.delete(.schedules, schedule.id, none)]); try await run([.delete(.portGroups, ports.id, none)]); try await run([.delete(.appGroups, group.id, none)])
        }
        let edits = times
        try await run([.replace(start.schedules), .replace(start.portGroups), .replace(start.appGroups), .replace(start.hostGroups)])
        let end = try await Self.read(store)
        #expect(end == start && saves >= 500)
        #expect(try await store.loadConfiguration().rules == rules, "the rules are as they were")
        print("TRIAL saves \(saves), schedules \(start.schedules.count), port groups \(start.portGroups.count), app groups \(start.appGroups.count), lists \(start.hostGroups.count), rules \(rules.count), one edit \(edits.sorted()[edits.count / 2]) at most \(edits.max() ?? .zero), all replaced \(times.last ?? .zero)")
    }

    @Test(.enabled(if: copy != nil)) func rulesOfACopyAreSavedAsTheyAreShown() async throws {
        let store = try Store(location: .file(URL(fileURLWithPath: try #require(Self.copy)))), start = try await store.loadConfiguration().rules
        let setup = LiveSetup(), clock = ContinuousClock(), now = Date(timeIntervalSinceReferenceDate: Date().timeIntervalSinceReferenceDate.rounded())
        guard case .done = try setup.run([.put(start, gone: [], order: nil)], now: now, isShown: true, mayLoosen: { true }) else { Issue.record("refused"); return }
        let taken = try setup.state().rules
        #expect(setup.isShown(as: start) && taken == start, "read alike")
        var shown = start, saves = 0, left = 0, times: [Duration] = []
        for number in 0..<520 {
            let one = try #require(shown.randomElement())
            var edited = one
            if number % 3 == 0 { edited.notes += "é" } else { edited.isPriority.toggle() }
            let command: LiveSetup.Command = number % 4 == 0 ? .switchRules([one.id], on: !one.isEnabled, isOwn: false) : .changeRules([edited])
            let begun = clock.now
            guard case .done(let changes, _, let some) = try setup.run([command], now: now, mayLoosen: { true }) else { Issue.record("refused"); return }
            changes.rules?.apply(to: &shown)
            times.append(clock.now - begun)
            left += some.count
            guard let changed = changes.rules?.items, !changed.isEmpty else { continue }
            #expect(changed.map(\.id) == [one.id])
            try await store.save(rules: changed)
            saves += 1
        }
        #expect(setup.isShown(as: shown))
        func byID(_ rules: [Rule]) -> [UUID: Rule] { Dictionary(rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first }) }
        #expect(try await byID(store.loadConfiguration().rules) == byID(shown), "saved as shown")
        let changed = shown.filter { byID(start)[$0.id] != $0 }
        try await store.save(rules: start.filter { rule in changed.contains { $0.id == rule.id } })
        #expect(try await byID(store.loadConfiguration().rules) == byID(start), "as before")
        #expect(saves >= 400)
        print("TRIAL rules \(start.count), saves \(saves), left \(left), one edit \(times.sorted()[times.count / 2]) at most \(times.max() ?? .zero)")
    }
}
