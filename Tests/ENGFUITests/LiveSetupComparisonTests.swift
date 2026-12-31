import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("The setup in the library as in AppModel") struct LiveSetupComparisonTests {
    private struct Numbers: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            let z = (state ^ (state >> 30)) &* 0xBF58_476D_1CE4_E5B9
            return z ^ (z >> 29)
        }
        mutating func below(_ n: Int) -> Int { Int.random(in: 0..<n, using: &self) }
    }

    private enum Difference: CaseIterable { case tagAdded, tagDeleted, isAwaited, buildKept }

    private struct Reference: Equatable {
        var schedules: [Schedule] = [], portGroups: [PortGroup] = [], appGroups: [AppGroup] = [], hostGroups: [HostGroup] = []

        private static func cleaned(_ entries: [String], _ most: Int, _ isValid: (String) -> Bool) -> [String] {
            var seen = Set<String>()
            return Array(entries.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { isValid($0) && seen.insert($0).inserted }.prefix(most))
        }

        mutating func add(_ group: HostGroup) {
            var group = group
            let several = group.kind == .group || group.kind == .application
            group.entries = several ? Self.cleaned(group.entries, HostGroup.maxEntries, HostGroup.isValid) : Array(group.entries.prefix(1))
            group.ports = group.kind == .application ? Self.cleaned(group.ports, PortGroup.maxEntries, PortGroup.isValid) : []
            hostGroups.append(group)
        }

        mutating func update(_ given: HostGroup, isLocked: Bool) {
            guard let i = hostGroups.firstIndex(where: { $0.id == given.id }) else { return }
            var group = given
            group.kind = hostGroups[i].kind
            let several = group.kind == .group || group.kind == .application
            if several { group.entries = Self.cleaned(group.entries, HostGroup.maxEntries, HostGroup.isValid) }
            group.ports = group.kind == .application ? Self.cleaned(group.ports, PortGroup.maxEntries, PortGroup.isValid) : []
            let room = max(0, BytePattern.maximumInConfiguration - hostGroups.filter { $0.id != group.id }.reduce(0) { $0 + $1.patterns.count })
            var seen = Set<BytePattern>()
            group.patterns = group.kind != .application ? []
                : Array(group.patterns.filter { $0.problem == nil && seen.insert($0).inserted }.prefix(min(BytePattern.maximumPerObject, room)))
            guard several || group.isWellFormed || group.entries.isEmpty else { return }
            guard RuleTightening.onlyRenames(hostGroups[i], to: group) || !isLocked else { return }
            hostGroups[i] = group
        }

        static func unpinned(_ group: AppGroup) -> AppGroup {
            var group = group
            group.members = group.members.map { $0.unpinned }
            return group
        }

        static func cleaned(_ group: PortGroup) -> PortGroup {
            var group = group, seen = Set<String>()
            group.entries = Array(group.entries.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { PortGroup.isValid($0) && seen.insert($0).inserted }.prefix(PortGroup.maxEntries))
            return group
        }

        mutating func update(_ group: AppGroup, isLocked: Bool) {
            guard let i = appGroups.firstIndex(where: { $0.id == group.id }), RuleTightening.onlyRenames(appGroups[i], to: group) || !isLocked else { return }
            appGroups[i] = Self.unpinned(group)
        }

        mutating func update(_ group: PortGroup, isLocked: Bool) {
            guard let i = portGroups.firstIndex(where: { $0.id == group.id }) else { return }
            let group = Self.cleaned(group)
            guard RuleTightening.onlyRenames(portGroups[i], to: group) || !isLocked else { return }
            portGroups[i] = group
        }

        mutating func update(_ schedule: Schedule, isLocked: Bool) {
            guard let i = schedules.firstIndex(where: { $0.id == schedule.id }) else { return }
            var renamedOnly = schedule
            renamedOnly.name = schedules[i].name
            guard renamedOnly == schedules[i] || !isLocked else { return }
            schedules[i] = schedule
        }

        mutating func merge(_ times: [Schedule], _ ports: [PortGroup], _ groups: [AppGroup], _ servers: [HostGroup] = []) {
            hostGroups += servers.filter { new in !hostGroups.contains { $0.id == new.id } }
            schedules += times.filter { new in !schedules.contains { $0.id == new.id } }
            for group in groups where !appGroups.contains(where: { $0.id == group.id }) { appGroups.append(group) }
            portGroups += ports.filter { new in !portGroups.contains { $0.id == new.id } }
        }
    }

    @MainActor private final class Run {
        let model: AppModel, store: Store
        var numbers: Numbers
        var old = Reference()
        var known: [AppGroup] = []
        let ids = (0..<6).map { _ in UUID() }
        var differences: Set<Difference> = []
        var counts: [String: Int] = [:]

        init(seed: UInt64) throws {
            store = try Store(location: .memory)
            model = AppModel(store: store, evaluator: RuleEngineEvaluator())
            numbers = Numbers(state: seed)
            model.bootstrapDefaults()
            model.isLoaded = true
            model.updateSettings(by: .user) { $0.settingsEditingProtected = true }
            model.unlockSettings()
        }


        func ref() -> AppRef {
            let name = ["Tool", "Größe", "a/b", "\"quoted\"", "日本", ""][numbers.below(6)]
            return numbers.below(2) == 0
                ? AppRef(name: name, path: "/opt/\(numbers.below(9))/tool", identifyBy: .path, pinnedHash: numbers.below(3) == 0 ? "ab12" : nil, signingIdentifier: "tool")
                : AppRef(name: name, bundleID: "com.example.\(numbers.below(9))", teamID: numbers.below(2) == 0 ? "TEAM123456" : nil)
        }

        func group(id: UUID = UUID()) -> AppGroup {
            AppGroup(id: id, name: ["One", "Zwei", "三", "", "tab\tname"][numbers.below(5)], members: (0..<numbers.below(4)).map { _ in ref() },
                     scheduleID: numbers.below(4) == 0 ? ids[numbers.below(6)] : nil, machineID: numbers.below(6) == 0 ? "mac" : nil,
                     category: ["", " Work ", "é"][numbers.below(3)], tags: numbers.below(3) == 0 ? ["Dev  Tools", "x"] : [])
        }

        func entries() -> [String] { (0..<numbers.below(4)).map { _ in ["443", "tcp:22", "8000-8100", "https", "53/udp"][numbers.below(5)] } }

        func portGroup(id: UUID = UUID()) -> PortGroup {
            Reference.cleaned(PortGroup(id: id, name: ["Web", "é", ""][numbers.below(3)], entries: entries(), machineID: numbers.below(6) == 0 ? "mac" : nil))
        }

        func schedule(id: UUID) -> Schedule {
            Schedule(id: id, name: ["Work", "Noc", ""][numbers.below(3)], weekdays: Set((1...7).filter { _ in numbers.below(2) == 0 }),
                     windows: (0..<numbers.below(3)).map { _ in .init(start: numbers.below(700), end: 700 + numbers.below(700)) })
        }

        func servers() -> [String] { (0..<numbers.below(4)).map { _ in ["a.example", "*.b.example", "10.0.0.0/8", "192.0.2.1-9", "192.0.2.7", "2001:db8::/32"][numbers.below(6)] } }

        func hostGroup() -> HostGroup {
            let kind = HostGroup.Kind.allCases[numbers.below(5)]
            func once<Entry: Hashable>(_ all: [Entry]) -> [Entry] { var seen = Set<Entry>(); return all.filter { seen.insert($0).inserted } }
            let entries = switch kind { case .group, .application: once(servers()); case .host: ["a.example"]; case .network: ["10.0.0.0/8"]; case .range: ["192.0.2.1-9"] }
            return HostGroup(name: ["Servers", "é", ""][numbers.below(3)], entries: entries, kind: kind, machineID: numbers.below(6) == 0 ? "mac" : nil,
                             ports: kind == .application ? once(self.entries()) : [], patterns: kind == .application ? once(patterns()) : [])
        }

        func patterns() -> [BytePattern] { (0..<numbers.below(5)).compactMap { _ in try? BytePattern.parse(hex: "0\(numbers.below(9))", direction: .outbound) } }

        var shown: Reference { Reference(schedules: model.schedules, portGroups: model.portGroups, appGroups: model.appGroups, hostGroups: model.hostGroups) }


        func edit() throws -> (name: String, may: Set<Difference>) {
            let some = model.appGroups.randomElement(using: &numbers), isLocked = model.isSettingsLocked
            switch numbers.below(20) {
            case 0, 1:
                let refs = (0..<numbers.below(4)).map { _ in ref() }, name = "New \(numbers.below(9))"
                old.appGroups.append(Reference.unpinned(AppGroup(id: model.addAppGroup(name: name, members: refs).id, name: name, members: refs)))
                return ("add", [])
            case 2, 3:
                var edited = some ?? group()
                switch numbers.below(5) {
                case 0: edited.name = "Renamed \(numbers.below(5))"
                case 1: edited.members.append(ref())
                case 2: edited.members.reverse()
                case 3: edited.scheduleID = numbers.below(2) == 0 ? nil : ids[numbers.below(6)]
                default: edited = numbers.below(3) == 0 ? edited : group(id: edited.id)
                }
                old.update(edited, isLocked: isLocked)
                model.updateAppGroup(edited)
                return ("change", [.buildKept])
            case 4:
                var edited = some ?? group()
                let (category, tags) = (["", " Play ", "Work"][numbers.below(3)], [[], ["Dev  TOOLS", "dev tools"], ["y"]][numbers.below(3)])
                model.setAppGroup(edited.id, category: category, tags: tags)
                edited.category = category.trimmingCharacters(in: .whitespacesAndNewlines); edited.tags = AppGroup.normalizedTags(tags)
                if edited != some { old.update(edited, isLocked: isLocked) }
                return ("tags", [.buildKept])
            case 5:
                let gone = some ?? group(), takesRules = numbers.below(2) == 0, named = Set(model.rules(targeting: gone).map(\.id))
                if named.isEmpty || takesRules && !isLocked { old.appGroups.removeAll { $0.id == gone.id } }
                let isDeleted = model.deleteAppGroup(gone.id, deletingRules: takesRules)
                #expect(model.rules.contains { named.contains($0.id) } == (!isDeleted && !named.isEmpty))
                return ("delete", gone.tags.isEmpty ? [] : [.tagDeleted])
            case 6:
                let groups = [some, known.randomElement(using: &numbers), group(), group()].compactMap(\.self)
                let ports = [model.portGroups.randomElement(using: &numbers), portGroup()].compactMap(\.self)
                let lists = [model.hostGroups.randomElement(using: &numbers), hostGroup()].compactMap(\.self).filter(\.isWellFormed), times = [schedule(id: ids[numbers.below(6)])]
                var rules: [Rule] = []
                if numbers.below(3) == 0, let list = lists.last {
                    rules = [Rule(action: .allow, condition: RuleCondition(server: .group(list.id)), groupID: try #require(model.defaultGroup).id)]
                } else if numbers.below(3) == 0, let group = groups.last {
                    rules = [Rule(action: .allow, condition: RuleCondition(app: .group(group.id)), groupID: try #require(model.defaultGroup).id)]
                }
                let named = model.rules + rules
                let newGroups = groups.filter { new in !model.appGroups.contains { $0.id == new.id } }
                let isTagged = newGroups.contains { !$0.tags.isEmpty }
                let isAwaited = newGroups.contains { new in named.contains { $0.condition.app == .group(new.id) } }
                    || ports.contains { new in !model.portGroups.contains { $0.id == new.id } && named.contains { $0.condition.port == .group(new.id) } }
                    || times.contains { new in !model.schedules.contains { $0.id == new.id } && (!model.scheduleUses(new.id).isEmpty || !model.profiles(usingSchedule: new.id).isEmpty) }
                old.merge(times, ports, groups, lists)
                let before = Set(model.rules.map(\.id))
                do { try model.importRules(from: RulesArchive(groups: model.groups, rules: rules, appGroups: groups, hostGroups: lists, portGroups: ports, schedules: times).encoded()) } catch {
                    #expect(isLocked && (isTagged || isAwaited) && Set(model.rules.map(\.id)) == before)
                    counts["merge, refused", default: 0] += 1
                }
                return ("merge", Set((isTagged ? [.tagAdded] : []) + (isAwaited ? [.isAwaited] : [])))
            case 7 where !isLocked:
                var groups = model.appGroups.shuffled(using: &numbers).dropLast(numbers.below(3)) + [group()]
                if numbers.below(2) == 0, !groups.isEmpty { groups[groups.startIndex].name = "From a file" }
                let ports = model.portGroups.shuffled(using: &numbers).dropLast(numbers.below(2)) + [portGroup()], times = [schedule(id: ids[numbers.below(6)])]
                let used = Set(model.rules.flatMap(\.objectIDs))
                let lists = model.hostGroups.shuffled(using: &numbers).dropLast(numbers.below(3)).filter(\.isWellFormed) + [hostGroup()]
                old.merge(times, [], [])
                old.hostGroups = Array(lists) + old.hostGroups.filter { here in used.contains(here.id) && !lists.contains { $0.id == here.id } }
                old.appGroups = Array(groups) + old.appGroups.filter { here in used.contains(here.id) && !groups.contains { $0.id == here.id } }
                old.portGroups = Array(ports) + old.portGroups.filter { here in used.contains(here.id) && !ports.contains { $0.id == here.id } }
                try model.importRules(from: RulesArchive(groups: model.groups, rules: model.rules, appGroups: Array(groups), hostGroups: Array(lists), portGroups: Array(ports), schedules: times).encoded(), mode: .replace)
                return ("file", [])
            case 8 where !isLocked:
                if numbers.below(3) == 0 { model.redoRuleChange() } else { model.undoRuleChange() }
                old = shown
                return ("undo", [])
            case 9:
                let entries = [" HTTPS ", "https", "nonsense!"] + entries(), made = model.addPortGroup(name: "Ports", entries: entries)
                old.portGroups.append(Reference.cleaned(PortGroup(id: made.id, name: "Ports", entries: entries)))
                #expect(old.portGroups.last == made)
                return ("add ports", [])
            case 10:
                var edited = model.portGroups.randomElement(using: &numbers) ?? portGroup()
                if numbers.below(2) == 0 { edited.name = "Renamed \(numbers.below(3))" } else { edited.entries += entries() }
                old.update(edited, isLocked: isLocked)
                model.updatePortGroup(edited)
                return ("change ports", [])
            case 11:
                let id = (model.portGroups.randomElement(using: &numbers) ?? portGroup()).id, takesRules = numbers.below(2) == 0
                let named = Set(model.rules(targetingPortGroup: id).map(\.id))
                if named.isEmpty || takesRules && !isLocked { old.portGroups.removeAll { $0.id == id } }
                let isDeleted = model.deletePortGroup(id, deletingRules: takesRules)
                #expect(model.rules.contains { named.contains($0.id) } == (!isDeleted && !named.isEmpty))
                return ("delete ports", [])
            case 12:
                old.schedules.append(model.addSchedule(name: "New"))
                return ("add schedule", [])
            case 13:
                var edited = model.schedules.randomElement(using: &numbers) ?? schedule(id: UUID())
                switch numbers.below(3) {
                case 0: edited.name = "Renamed \(numbers.below(3))"
                case 1: edited = schedule(id: edited.id)
                default: edited.windows = [.init(start: 0, end: 60)]
                }
                old.update(edited, isLocked: isLocked)
                model.updateSchedule(edited)
                return ("change schedule", [])
            case 14:
                let id = model.schedules.randomElement(using: &numbers)?.id ?? UUID()
                if model.scheduleUses(id).isEmpty, model.profiles(usingSchedule: id).isEmpty || !isLocked { old.schedules.removeAll { $0.id == id } }
                if model.deleteSchedule(id) { #expect(model.profiles(usingSchedule: id).isEmpty) }
                return ("delete schedule", [])
            case 15:
                let kind = HostGroup.Kind.allCases[numbers.below(5)], entries = [" A.Example ", "a.example", "no!"].shuffled(using: &numbers) + servers(), ports = [" HTTPS "] + entries
                let made = model.addHostGroup(name: "Servers", entries: entries, kind: kind, ports: ports)
                old.add(HostGroup(id: made.id, name: "Servers", entries: entries, kind: kind, ports: ports))
                #expect(old.hostGroups.last == made)
                return ("add servers", [])
            case 16, 17:
                var edited = model.hostGroups.randomElement(using: &numbers) ?? hostGroup()
                switch numbers.below(6) {
                case 0: edited.name = "Renamed \(numbers.below(3))"
                case 1: edited.entries += servers()
                case 2: edited.entries = servers()
                case 3: edited.patterns += patterns(); edited.ports += entries()
                case 4: edited.kind = HostGroup.Kind.allCases[numbers.below(5)]
                default: edited.machineID = edited.machineID == nil ? "mac" : nil
                }
                old.update(edited, isLocked: isLocked)
                model.updateHostGroup(edited)
                return ("change servers", [])
            case 18:
                let id = (model.hostGroups.randomElement(using: &numbers) ?? hostGroup()).id, takesRules = numbers.below(2) == 0
                let named = Set(model.rules(targetingHostGroup: id).map(\.id))
                if named.isEmpty || takesRules && !isLocked { old.hostGroups.removeAll { $0.id == id || named.contains($0.id) } }
                let isDeleted = model.deleteHostGroup(id, deletingRules: takesRules)
                #expect(model.rules.contains { named.contains($0.id) } == (!isDeleted && !named.isEmpty))
                return ("delete servers", [])
            default:
                return ("nothing", [])
            }
        }

        func step() throws {
            if numbers.below(3) == 0 { if model.isSettingsLocked { model.unlockSettings() } else { model.lockSettings() } }
            try refer()
            let before = shown, isLocked = model.isSettingsLocked
            let (name, may) = try edit()
            known += model.appGroups.prefix(2)
            counts[name + (shown == before ? isLocked ? ", locked" : ", same" : ""), default: 0] += 1
            guard old != shown else { return }
            if may == [.buildKept] {
                let differing = zip(shown.appGroups, old.appGroups).filter { $0 != $1 }
                #expect(differing.count == 1 && differing.allSatisfy { Reference.unpinned($0) == $1 } && shown.appGroups.count == old.appGroups.count)
                differences.insert(.buildKept)
            } else {
                #expect(isLocked && shown == before && !may.isEmpty, "\(name)")
                if may.count == 1 { differences.formUnion(may) }
            }
            old = shown
        }

        func refer() throws {
            guard numbers.below(3) == 0 else { return }
            var rule = Rule(action: .deny, condition: RuleCondition(), groupID: try #require(model.defaultGroup).id)
            switch numbers.below(6) {
            case 5: rule.condition.server = .group(model.hostGroups.randomElement(using: &numbers)?.id ?? UUID())
            case 0: rule.condition.app = .group(model.appGroups.randomElement(using: &numbers)?.id ?? UUID())
            case 1: rule.condition.port = .group(model.portGroups.randomElement(using: &numbers)?.id ?? UUID())
            case 2: rule.condition.port = .single(443); rule.scheduleID = ids[numbers.below(6)]
            default:
                guard var profile = model.profiles.randomElement(using: &numbers) else { return }
                profile.scheduleID = numbers.below(3) == 0 ? nil : model.schedules.randomElement(using: &numbers)?.id
                return model.updateProfile(profile, by: .app)
            }
            model.addRule(rule)
        }

        func saved() async throws -> Reference {
            func setting<T: Decodable>(_ key: String) async throws -> [T] {
                try await store.setting(key).map { try JSONDecoder().decode([T].self, from: Data($0.utf8)) } ?? []
            }
            return Reference(schedules: try await setting(StoreKey.schedules), portGroups: try await setting(StoreKey.portGroups),
                             appGroups: Self.sorted(try await store.loadConfiguration().appGroups), hostGroups: try await setting(StoreKey.hostGroups))
        }

        static func sorted(_ groups: [AppGroup]) -> [AppGroup] { groups.sorted { $0.id.uuidString < $1.id.uuidString } }
    }

    @Test func randomEditsHaveOneResult() async throws {
        var differences: Set<Difference> = [], counts: [String: Int] = [:]
        for seed in UInt64(1)...20 {
            let run = try Run(seed: seed)
            for number in 0..<200 {
                try run.step()
                guard number % 50 == 49 else { continue }
                await run.model.flushPersistence()
                var shown = run.shown
                shown.appGroups = Run.sorted(shown.appGroups)
                #expect(try await run.saved() == shown)
                #expect(try run.model.liveSetup.unwritten() == nil && !run.model.hasUnsavedSetup)
            }
            let state = try run.model.liveSetup.state()
            #expect(Reference(schedules: state.schedules, portGroups: state.portGroups, appGroups: state.appGroups, hostGroups: state.hostGroups) == run.shown)
            differences.formUnion(run.differences)
            counts.merge(run.counts) { $0 + $1 }
        }
        #expect(differences == Set(Difference.allCases))
        for name in ["add", "change", "change, locked", "tags", "tags, locked", "delete", "delete, locked", "delete, same", "merge", "merge, refused", "file", "undo", "add ports",
                     "change ports", "change ports, locked", "delete ports", "delete ports, locked", "add schedule", "change schedule",
                     "change schedule, locked", "delete schedule", "delete schedule, locked", "add servers",
                     "change servers", "change servers, locked", "change servers, same", "delete servers", "delete servers, locked"] {
            #expect(counts[name, default: 0] > 3, "\(name) is hardly tried: \(counts[name, default: 0])")
        }
    }

    @Test func aPortGroupIsSavedWhileApplicationGroupsWait() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent("engf.sqlite"), store = try Store(location: .file(url)), model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.load()
        model.settings.keepDailyBackups = false
        await model.flushPersistence()
        let raw = try SQLiteDatabase(path: url.path)
        try raw.run("CREATE TRIGGER full BEFORE INSERT ON app_groups BEGIN SELECT RAISE(ABORT, 'no'); END")
        let programs = model.addAppGroup(name: "Programs"), ports = model.addPortGroup(name: "Web", entries: ["443"])
        await model.flushPersistence()
        #expect(try await store.setting(StoreKey.portGroups)?.contains(ports.id.uuidString) == true)
        #expect(try await store.loadConfiguration().appGroups.isEmpty && model.hasUnsavedSetup)
        let waiting = try #require(try model.liveSetup.unwritten())
        #expect(waiting.settings.isEmpty && waiting.appGroups.map(\.id) == [programs.id])
        try raw.run("DROP TRIGGER full")
        await model.flushPersistence()
        #expect(try await store.loadConfiguration().appGroups == [programs])
        #expect(try model.liveSetup.unwritten() == nil && !model.hasUnsavedSetup)
        await model.stop()
    }

    @Test func aListThatCouldNotBeSavedIsSavedAgainAsItIsThen() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent("engf.sqlite"), store = try Store(location: .file(url)), model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.load()
        model.settings.keepDailyBackups = false
        await model.flushPersistence()
        let raw = try SQLiteDatabase(path: url.path)
        try raw.run("CREATE TRIGGER full BEFORE INSERT ON settings WHEN NEW.key = 'portGroups' AND NEW.value LIKE '%Web%' BEGIN SELECT RAISE(ABORT, 'no'); END")
        var ports = model.addPortGroup(name: "Web", entries: ["443"])
        await model.flushPersistence()
        #expect(model.hasUnsavedSetup)
        ports.name = "Web pages"
        model.updatePortGroup(ports)
        ports.name = "Mail"
        model.updatePortGroup(ports)
        await model.flushPersistence()
        #expect(try await store.setting(StoreKey.portGroups)?.contains("Mail") == true)
        try raw.run("DROP TRIGGER full")
        await model.flushPersistence()
        let saved = try #require(try await store.setting(StoreKey.portGroups))
        #expect(try JSONDecoder().decode([PortGroup].self, from: Data(saved.utf8)) == [ports])
        #expect(try model.liveSetup.unwritten() == nil && !model.hasUnsavedSetup)
        await model.stop()
    }

    @Test func aRuleSetThatCouldNotBeSavedConfirmsNothing() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent("engf.sqlite"), store = try Store(location: .file(url)), model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.load()
        model.settings.keepDailyBackups = false
        await model.flushPersistence()
        let raw = try SQLiteDatabase(path: url.path), file = AppGroup(name: "From a file")
        try raw.run("CREATE TRIGGER full BEFORE INSERT ON app_groups BEGIN SELECT RAISE(ABORT, 'no'); END")
        try model.importRules(from: RulesArchive(groups: model.groups, rules: model.rules, appGroups: [file]).encoded(), mode: .replace)
        let later = model.addSchedule(name: "Later")
        await model.flushPersistence()
        #expect(try model.liveSetup.unwritten()?.appGroups.map(\.id) == [file.id] && model.hasUnsavedSetup)
        try raw.run("DROP TRIGGER full")
        for _ in 0..<2 { await model.flushPersistence() }
        #expect(try await store.loadConfiguration().appGroups == [file])
        #expect(try await store.setting(StoreKey.schedules)?.contains(later.id.uuidString) == true)
        #expect(try model.liveSetup.unwritten() == nil && !model.hasUnsavedSetup)
        await model.stop()
    }

    @Test func aRuleIsNeverSavedWithoutItsList() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent("engf.sqlite"), store = try Store(location: .file(url)), model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.load()
        model.settings.keepDailyBackups = false
        let home = try #require(model.defaultGroup).id, app = AppRef(name: "Tool", path: "/opt/tool", identifyBy: .path)
        for server in ["a.example", "b.example", "c.example"] {
            model.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(app), server: .host(server)), groupID: home))
        }
        await model.flushPersistence()
        let raw = try SQLiteDatabase(path: url.path)
        try raw.run("CREATE TRIGGER full BEFORE INSERT ON settings WHEN NEW.key = 'hostGroups' BEGIN SELECT RAISE(ABORT, 'no'); END")
        #expect(model.mergeRules() == 2)
        let merged = try #require(model.rules.first { $0.condition.server == .group($0.id) })
        await model.flushPersistence()
        #expect(try await store.loadConfiguration().rules.contains { $0.id == merged.id } == false)
        #expect(try model.liveSetup.unwritten()?.settings[.hostGroups]?.contains("c.example") == true)
        #expect(model.removeServer("c.example", fromListOf: merged.id) == .removed)
        try raw.run("DROP TRIGGER full")
        for _ in 0..<2 { await model.flushPersistence() }
        let saved = try await store.loadConfiguration().rules, text = try #require(try await store.setting(StoreKey.hostGroups))
        #expect(saved.contains { $0.id == merged.id } && saved.count == model.rules.count)
        #expect(try JSONDecoder().decode([HostGroup].self, from: Data(text.utf8)) == model.hostGroups && !text.contains("c.example"))
        #expect(try model.liveSetup.unwritten() == nil && !model.hasUnsavedSetup)
        await model.stop()
    }

    @Test func aPortGroupTakesRulesWithTheirListsAlong() throws {
        let run = try Run(seed: 1), model = run.model, ports = model.addPortGroup(name: "Web", entries: ["443"])
        var rule = Rule(action: .deny, condition: RuleCondition(port: .group(ports.id)), groupID: try #require(model.defaultGroup).id)
        rule.condition.server = .group(rule.id)
        model.put(hostGroups: [HostGroup(id: rule.id, name: "Its own", entries: ["a.example"]), HostGroup(name: "Other", entries: ["b.example"])])
        model.addRule(rule)
        #expect(model.deletePortGroup(ports.id, deletingRules: true))
        #expect(model.portGroups.isEmpty && model.hostGroups.map(\.name) == ["Other"] && !model.rules.contains { $0.id == rule.id })
        model.undoRuleChange()
        #expect(model.portGroups == [ports] && model.hostGroups.count == 2 && model.rules.contains { $0.id == rule.id })
        #expect(model.deleteHostGroup(rule.id, deletingRules: true) && model.hostGroups.map(\.name) == ["Other"] && !model.rules.contains { $0.id == rule.id })
    }

    @Test func aRuleGroupGoesWithTheListsOfItsRules() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent("engf.sqlite"), store = try Store(location: .file(url)), model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        await model.load()
        model.settings.keepDailyBackups = false
        let group = model.addGroup(name: "Work"), app = AppRef(name: "Tool", path: "/opt/tool", identifyBy: .path)
        for server in ["a.example", "b.example"] {
            model.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(app), server: .host(server)), groupID: group.id))
        }
        #expect(model.mergeRules() == 1)
        await model.flushPersistence()
        let merged = try #require(model.rules.first { $0.groupID == group.id })
        model.isSetupLost = true
        #expect(model.removeServer("a.example", fromListOf: merged.id) == .refused && model.rules.contains(merged))
        model.isSetupLost = false
        let raw = try SQLiteDatabase(path: url.path)
        try raw.run("CREATE TRIGGER full BEFORE DELETE ON rule_groups BEGIN SELECT RAISE(ABORT, 'no'); END")
        #expect(model.deleteGroup(group.id) && model.hostGroups.isEmpty)
        await withCheckedContinuation { model.persist(.barrier($0)) }
        #expect(try await store.loadConfiguration().rules.contains { $0.id == merged.id })
        #expect(try await store.setting(StoreKey.hostGroups)?.contains("a.example") == true)
        try raw.run("DROP TRIGGER full")
        for _ in 0..<2 { await model.flushPersistence() }
        #expect(try await store.loadConfiguration().rules.contains { $0.id == merged.id } == false)
        #expect(try await store.setting(StoreKey.hostGroups) == "[]" && !model.hasUnsavedSetup)
        await model.stop()
    }

    @Test func undoBringsRulesBackOnlyWithTheirGroups() throws {
        let run = try Run(seed: 1), model = run.model, twin = PortGroup(name: "Twin", entries: ["443"])
        let long = AppGroup(name: String(repeating: "n", count: 2_000))
        model.put(portGroups: [twin, twin], appGroups: [long])
        let rule = Rule(action: .deny, condition: RuleCondition(app: .group(long.id)), groupID: try #require(model.defaultGroup).id)
        model.addRule(rule)
        #expect(model.deleteAppGroup(long.id, deletingRules: true) && model.appGroups.isEmpty)
        model.undoRuleChange()
        #expect(model.rules.contains { $0.condition.app == .group(long.id) } && model.appGroups == [long] && model.portGroups == [twin])
        #expect(ConfigurationValidator.check(model.engineConfiguration).allSatisfy { !$0.holdsBack })
    }

    @Test func aLostSetupIsLeftAsItIs() throws {
        let run = try Run(seed: 1), model = run.model, group = model.addAppGroup(name: "One")
        let rule = Rule(action: .deny, condition: RuleCondition(app: .group(group.id)), groupID: try #require(model.defaultGroup).id)
        model.addRule(rule)
        let rules = model.rules.map(\.id)
        model.isSetupLost = true
        #expect(!model.deleteAppGroup(group.id, deletingRules: true) && model.lastError != nil)
        model.undoRuleChange()
        #expect(model.rules.map(\.id) == rules && model.appGroups == [group] && model.hasUnsavedSetup && model.unwrittenSetup() == nil)
        #expect(throws: (any Error).self) { try model.importRules(from: RulesArchive(groups: model.groups, rules: [], appGroups: []).encoded(), mode: .replace) }
        #expect(model.rules.map(\.id) == rules)
    }

    @Test func aCopyThatFellBehindIsMadeAnew() throws {
        let model = try Run(seed: 1).model, group = AppGroup(name: "Unseen")
        _ = try model.liveSetup.run([.add(group, .init(rules: 0))]) { true }
        #expect(model.appGroups.isEmpty)
        model.checkSetup()
        #expect(model.appGroups == [group])
    }

    @Test func theLibraryTakesGroupsAsTheyAreSaved() async throws {
        let saved = [AppGroup(name: "One", members: [T.slack.ref()], tags: ["x"]), AppGroup(name: "Two")]
        let setup = LiveSetup(), json = try JSONEncoder().encode(saved)
        #expect(setup.load(.appGroups, json) == .done)
        #expect(setup.load(.appGroups, Data("{}".utf8)) == .unreadable)
        #expect(try setup.state().appGroups == saved && setup.isShown(as: saved) && !setup.isShown(as: saved.reversed()))
        var renamed = saved[0]
        renamed.name = "New"
        _ = try setup.run([.change(renamed)]) { false }
        #expect(setup.load(.appGroups, json) == .waiting)
        let unwritten = try #require(try setup.unwritten())
        #expect(unwritten.appGroups.map(\.id) == [renamed.id] && unwritten.deletedAppGroups.isEmpty && unwritten.settings.isEmpty)
        let awaited = AppGroup(name: "Awaited")
        for (rules, asks) in [(0, false), (1, true)] {
            let new = AppGroup(name: "Awaited")
            var isAsked = false
            _ = try LiveSetup().run([.addMissing([awaited, new]) { .init(rules: $0 == new.id ? rules : 0) }]) { isAsked = true; return true }
            #expect(isAsked == asks)
        }
        guard case .refused(.missing, command: 1, item: nil) = try setup.run([.delete(.appGroups, saved[1].id, .init(rules: 0)), .change(AppGroup(name: "Nowhere"))], mayLoosen: { true }) else {
            Issue.record("the second command is refused"); return
        }
        #expect(setup.isShown(as: [renamed, saved[1]]))
    }

    @Test func aNoAndAChangeMeanwhileAreToldApart() throws {
        let setup = LiveSetup(), awaited = AppGroup(name: "Awaited"), command = LiveSetup.Command.add(awaited, .init(rules: 1))
        guard case .declined = try setup.run([command], mayLoosen: { false }) else { Issue.record("it was a no"); return }
        let answer = try setup.run([command]) {
            _ = try? setup.run([.add(AppGroup(name: "Other"), .init(rules: 0))]) { true }
            return true
        }
        guard case .outdated = answer else { Issue.record("something else changed"); return }
        #expect(try setup.state().appGroups.map(\.name) == ["Other"])
    }

    @Test func twoWithOneIDKeepTheirTurnWhenTheListMoves() throws {
        let twin = UUID(), schedules = [Schedule(name: "Moves"), Schedule(id: twin, name: "One"), Schedule(id: twin, name: "Two")]
        let setup = LiveSetup()
        #expect(setup.load(.schedules, try JSONEncoder().encode(schedules)) == .done)
        var shown = schedules
        guard case .done(let changes, _, _) = try setup.run([.delete(.schedules, schedules[0].id, .init(rules: 0)), .add(schedules[0], .init(rules: 0))], mayLoosen: { true }) else {
            Issue.record("nothing speaks against it"); return
        }
        #expect(changes.schedules?.order != nil)
        changes.schedules?.apply(to: &shown)
        #expect(shown.map(\.name) == ["One", "Two", "Moves"] && setup.isShown(as: shown))
    }

    @Test func whatALaterVersionSavedStays() async throws {
        let setup = LiveSetup(), id = UUID().uuidString
        let schedules = #"[{"id":"\#(id)","name":"Work","weekdays":[2],"windows":[],"season":"winter/spring"},{"id":"\#(UUID().uuidString)","shape":7}]"#
        #expect(setup.load(.schedules, Data(schedules.utf8)) == .done)
        var schedule = try #require(try setup.state().schedules.first)
        schedule.name = "Office"
        _ = try setup.run([.change(schedule)]) { false }
        let group = AppGroup(name: "Tools"), json = String(decoding: try JSONEncoder().encode(group), as: UTF8.self)
        #expect(setup.load(.appGroups, Data("[\(json.dropLast()),\"mode\":\"strict/a\"}]".utf8)) == .done)
        var renamed = group
        renamed.name = "Programs"
        _ = try setup.run([.change(renamed)]) { false }
        let store = try Store(location: .memory)
        let unwritten = try #require(try setup.unwritten()), text = try #require(unwritten.appGroups.first?.text)
        try await store.save(appGroups: unwritten.appGroups, deleting: unwritten.deletedAppGroups)
        try await store.setSetting(StoreKey.schedules, #require(unwritten.settings[.schedules]))
        let saved = try #require(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        #expect(saved["mode"] as? String == "strict/a" && saved["name"] as? String == "Programs")
        #expect(try await store.loadConfiguration().appGroups == [renamed])
        let list = try #require(try await store.setting(StoreKey.schedules))
        let items = try #require(try JSONSerialization.jsonObject(with: Data(list.utf8)) as? [[String: Any]])
        #expect(items.count == 2 && items[0]["season"] as? String == "winter/spring" && items[0]["name"] as? String == "Office" && items[1]["shape"] as? Int == 7)
    }
}

private extension AppRef {
    var unpinned: AppRef {
        guard pinnedHash != nil else { return self }
        var any = self
        any.pinnedHash = nil
        return any
    }
}
