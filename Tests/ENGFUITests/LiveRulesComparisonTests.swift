import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

struct SeededNumbers: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        let z = (state ^ (state >> 30)) &* 0xBF58_476D_1CE4_E5B9
        return z ^ (z >> 29)
    }
    mutating func below(_ n: Int) -> Int { Int.random(in: 0..<n, using: &self) }
}

@MainActor @Suite("The rules in the library as in AppModel") struct LiveRulesComparisonTests {
    @MainActor private struct Reference {
        var rules: [Rule], now: Date, isLocked = false

        private static func sameBehaviour(_ new: Rule, as old: Rule) -> Bool {
            var kept = old
            (kept.isEnabled, kept.name, kept.notes, kept.createdAt, kept.modifiedAt) = (new.isEnabled, new.name, new.notes, new.createdAt, new.modifiedAt)
            (kept.lastMatchedAt, kept.matchCount, kept.sortOrder, kept.isUnapproved) = (new.lastMatchedAt, new.matchCount, new.sortOrder, new.isUnapproved)
            return kept == new
        }

        mutating func add(_ rule: Rule) {
            guard RuleValidator.validate(rule).isEmpty else { return }
            var placed = Scanners.chosen(rule)
            placed.sortOrder = (rules.filter { $0.groupID == rule.groupID }.map(\.sortOrder).max() ?? -1) + 1
            rules.append(placed)
        }

        mutating func update(_ changes: [Rule]) {
            let loosens = changes.contains { edited in
                rules.first { $0.id == edited.id }.map { !RuleTightening.onlyTightens($0, to: edited) || (Scanners.isOnlyListed($0) && !edited.isEnabled) } ?? false
            }
            guard !loosens || !isLocked else { return }
            for edited in changes {
                guard let i = rules.firstIndex(where: { $0.id == edited.id }) else { continue }
                if BuiltInRules.isBuiltIn(ruleID: edited.id), !Self.sameBehaviour(edited, as: rules[i]) { continue }
                guard RuleValidator.validate(edited).isEmpty else { continue }
                rules[i] = Scanners.lasting(edited)
                rules[i].modifiedAt = now
            }
        }

        mutating func delete(_ ids: [UUID]) {
            let doomed = Set(ids.filter { !BuiltInRules.isBuiltIn(ruleID: $0) })
            guard !isLocked else { return }
            rules.removeAll { doomed.contains($0.id) }
        }

        mutating func turn(_ ids: [UUID], on: Bool, isOwn: Bool) {
            let turnsOff = { (rule: Rule) in rule.isEnabled || (!isOwn && Scanners.isOnlyListed(rule)) }
            guard on || isOwn || !isLocked || !rules.contains(where: { ids.contains($0.id) && turnsOff($0) }) else { return }
            for i in rules.indices where ids.contains(rules[i].id) && (on ? !rules[i].isEnabled : turnsOff(rules[i])) {
                rules[i].isEnabled = on
                rules[i] = Scanners.lasting(rules[i])
                rules[i].modifiedAt = now
            }
        }

        mutating func approve(_ ids: [UUID]) { for i in rules.indices where ids.contains(rules[i].id) { rules[i].isUnapproved = false } }

        mutating func copy(_ id: UUID, as new: UUID) {
            guard var copy = rules.first(where: { $0.id == id }) else { return }
            (copy.id, copy.createdAt, copy.modifiedAt, copy.matchCount, copy.lastMatchedAt) = (new, now, nil, 0, nil)
            if !copy.name.isEmpty { copy.name += " copy" }
            if copy.condition.server == .group(id) { copy.condition.server = .group(new) }
            add(copy)
        }

        mutating func count(_ id: UUID, at date: Date) {
            guard let i = rules.firstIndex(where: { $0.id == id }) else { return }
            rules[i].matchCount += 1
            rules[i].lastMatchedAt = max(rules[i].lastMatchedAt ?? date, date)
        }

        mutating func endExpired() { rules.removeAll { if case .until(let end) = $0.lifetime { end <= now } else { false } } }

        mutating func quit(_ app: String) {
            let versioned = VersionedPath.pattern(for: app)
            rules.removeAll { rule in
                guard rule.lifetime == .untilQuit, case .app(let ref) = rule.condition.app else { return false }
                return ref.bundleID == app || ref.path.map { $0 == app || $0 == versioned } == true
            }
        }
    }

    @MainActor private final class Run {
        let store: Store, model: AppModel
        var numbers: SeededNumbers, now = Date(timeIntervalSinceReferenceDate: 800_000_000.123_456), counts: [String: Int] = [:]

        init(seed: UInt64) throws {
            store = try Store(location: .memory)
            model = AppModel(store: store, evaluator: RuleEngineEvaluator())
            numbers = SeededNumbers(state: seed)
            model.bootstrapDefaults()
            model.isLoaded = true
            model.updateSettings(by: .user) { $0.settingsEditingProtected = true; $0.revertRiskyChanges = false }
            model.groups.append(RuleGroup(id: Scanners.groupID, name: Scanners.groupName))
            model.clock = { [weak self] in self?.now ?? Date() }
            model.rules += BuiltInRules.factory(createdAt: now).prefix(4)
            model.persist(.rules(model.rules))
        }

        func pick<T>(_ all: [T]) -> T { all[numbers.below(all.count)] }

        func rule() -> Rule {
            let path = "/opt/\(numbers.below(3))/tool", home = model.groups[numbers.below(model.groups.count)].id
            let app: AppMatcher = pick([.any, .app(AppRef(name: "Tool é", path: path, identifyBy: .path)), .app(AppRef(name: "App", bundleID: "com.example.\(numbers.below(3))", teamID: "TEAM123456"))])
            let server: ServerMatcher = pick([.any, .host("a.example"), .domain("example.com"), .cidr(CIDR("10.0.0.0/8")!), .regex("^a+$"), .regex("("), .host("not valid!")])
            var rule = Rule(name: pick(["", "Mine", "\"quoted\" 日本"]), action: pick([.allow, .deny, .ask, .pass]),
                            condition: RuleCondition(app: app, server: server, port: pick([.any, .single(443), .range(80, 90), .range(9, 3)])),
                            isEnabled: numbers.below(3) > 0, createdAt: now.addingTimeInterval(-Double(numbers.below(1000)) / 7),
                            lifetime: pick([.forever, .forever, .untilQuit, .untilLogout, .until(now.addingTimeInterval(Double(numbers.below(300))))]),
                            groupID: home, isPriority: numbers.below(4) == 0, isUnapproved: numbers.below(3) == 0)
            if numbers.below(4) == 0 { rule.vpn = pick([.required, .exempt]) }
            if numbers.below(5) == 0 { rule.extras = RuleExtras(sound: "Ping") }
            if numbers.below(6) == 0 { rule.scheduledAction = pick([.allow, .deny, .pass]) }
            return rule
        }

        func edited(_ rule: Rule) -> Rule {
            var edited = rule
            switch numbers.below(9) {
            case 0: edited.name = "Renamed \(numbers.below(5))"
            case 1: edited.action = pick([.allow, .deny, .ask, .pass])
            case 2: edited.condition = self.rule().condition
            case 3: edited.isPriority.toggle()
            case 4: edited.lifetime = self.rule().lifetime
            case 5: edited.isEnabled.toggle()
            case 6: edited.groupID = pick(model.groups).id
            case 7: edited.notes = "note"
            default: edited = self.rule(); edited.id = rule.id
            }
            (edited.matchCount, edited.lastMatchedAt) = (rule.matchCount, rule.lastMatchedAt)
            return edited
        }

        func step() async throws {
            now.addTimeInterval(Double(numbers.below(40)) + 0.1)
            if numbers.below(4) == 0 { if model.isSettingsLocked { model.unlockSettings() } else { model.lockSettings() } }
            var old = Reference(rules: model.rules, now: now, isLocked: model.isSettingsLocked)
            let some = (0...numbers.below(3)).map { _ in pick(model.rules) }, ids = some.map(\.id) + (numbers.below(4) == 0 ? [UUID()] : [])
            let name: String
            switch numbers.below(12) {
            case 0, 1, 2:
                name = "add"
                let new = rule()
                old.add(new)
                #expect(model.addRule(new) == old.rules.first { $0.id == new.id })
            case 3, 4:
                name = "change"
                var seen = Set<UUID>()
                let changes = some.filter { seen.insert($0.id).inserted }.map(edited)
                old.update(changes)
                _ = model.updateRules(changes)
            case 5:
                name = "delete"
                old.delete(ids)
                _ = model.deleteRules(ids)
            case 6:
                name = "turn"
                let on = numbers.below(2) == 0, isOwn = numbers.below(3) == 0
                old.turn(ids, on: on, isOwn: isOwn)
                model.setRulesEnabled(ids, on, by: isOwn ? .app : .user)
            case 7:
                name = "approve"
                old.approve([ids[0]])
                model.approveRule(ids[0])
            case 8:
                name = "copy"
                if let copy = model.duplicateRule(ids[0]) { old.copy(ids[0], as: copy.id) } else { #expect(!RuleValidator.validate(some[0]).isEmpty) }
            case 9:
                name = "count"
                let at = now.addingTimeInterval(-Double(numbers.below(50)) / 3)
                for id in Set(ids) { old.count(id, at: at); model.countMatch(of: id, at: at) }
                model.applyMatchCounts()
            case 10:
                name = "end"
                old.endExpired()
                model.endExpiredRules(at: now)
            default:
                name = "quit"
                let app = pick(["/opt/1/tool", "com.example.1"])
                old.quit(app)
                model.appDidQuit(appID: app)
            }
            let isSame = old.rules == model.rules
            #expect(isSame, "\(name), \(old.isLocked ? "locked" : "open"): \(zip(old.rules, model.rules).filter { $0 != $1 })")
            counts[name + (model.isSettingsLocked ? ", locked" : ""), default: 0] += 1
        }
    }

    @Test func randomEditsHaveOneResult() async throws {
        var counts: [String: Int] = [:]
        for seed in UInt64(1)...20 {
            let run = try Run(seed: seed)
            for number in 0..<200 {
                try await run.step()
                guard number % 50 == 49 else { continue }
                #expect(run.model.liveSetup.isShown(as: run.model.rules))
                await run.model.flushPersistence()
                let saved = try await run.store.loadConfiguration().rules, shown = run.model.rules
                #expect(Set(saved.map(\.id)) == Set(shown.map(\.id)))
                let byID = Dictionary(saved.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
                let unlike = shown.filter { rule in byID[rule.id].map { Self.isAlike($0, rule) } != true }
                #expect(unlike.isEmpty, "seed \(seed), step \(number): \(unlike.map { (shown: $0, saved: byID[$0.id]) })")
            }
            counts.merge(run.counts) { $0 + $1 }
        }
        for name in ["add", "change", "delete", "turn", "approve", "copy", "count", "end", "quit"] {
            #expect(counts[name, default: 0] > 50 && counts[name + ", locked", default: 0] > 50, "\(name) is hardly tried")
        }
    }

    private static func isAlike(_ saved: Rule, _ rule: Rule) -> Bool {
        func rounded(_ rule: Rule) -> Rule {
            func date(_ date: Date) -> Date { Date(timeIntervalSinceReferenceDate: (date.timeIntervalSinceReferenceDate * 1000).rounded() / 1000) }
            var rule = rule
            rule.createdAt = date(rule.createdAt); rule.modifiedAt = rule.modifiedAt.map(date); rule.lastMatchedAt = rule.lastMatchedAt.map(date)
            if case .until(let end) = rule.lifetime { rule.lifetime = .until(date(end)) }
            return rule
        }
        return rounded(saved) == rounded(rule)
    }

    @Test func withoutTheLibraryRulesStillComeAndEnd() async throws {
        let store = try Store(location: .memory), model = AppModel(store: store, evaluator: RuleEngineEvaluator())
        model.bootstrapDefaults()
        model.isLoaded = true
        let home = try #require(model.defaultGroup).id, now = model.clock()
        let tool = RuleCondition(app: .app(AppRef(name: "Tool", path: "/opt/tool", identifyBy: .path)))
        func rule(_ lifetime: RuleLifetime) -> Rule { Rule(action: .allow, condition: tool, lifetime: lifetime, groupID: home) }
        let quit = try #require(model.addRule(rule(.untilQuit))), logout = try #require(model.addRule(rule(.untilLogout)))
        let restart = try #require(model.addRule(rule(.untilRestart))), over = try #require(model.addRule(rule(.until(now))))
        let ends: [LiveSetup.End] = [.time, .logout, .launch(afterRestart: false, afterLogout: true), .launch(afterRestart: true, afterLogout: false), .quit(app: "/opt/tool", pattern: nil)]
        let known = ends.map { model.rulesEnding($0, at: now) }
        #expect(known == [[over.id], [logout.id], [quit.id, logout.id, over.id], [quit.id, restart.id, over.id], [quit.id]])
        model.isSetupLost = true
        #expect(ends.map { model.rulesEnding($0, at: now) } == known, "the same without the library")
        var block = try #require(model.addRule(Rule(action: .deny, condition: tool, lifetime: .until(now), groupID: home)))
        block.lifetime = .until(now.addingTimeInterval(60))
        #expect(model.updateRule(block, by: .app) && model.rule(id: block.id)?.lifetime == block.lifetime)
        #expect(block.sortOrder == 4)
        model.appDidQuit(appID: "/opt/tool")
        #expect(model.rule(id: quit.id) == nil)
        await model.flushPersistence()
        #expect(Set(try await store.loadConfiguration().rules.map(\.id)) == [logout.id, restart.id, over.id, block.id])
    }

    @Test func anEditOfManyRulesIsQuick() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator()), home = UUID()
        let rules = (0..<2_200).map { Rule(name: "Rule \($0)", action: .deny, condition: RuleCondition(server: .host("h\($0).example")), groupID: home, sortOrder: $0) }
        let setup = model.liveSetup, clock = ContinuousClock()
        func time(_ change: () throws -> LiveSetup.Answer) rethrows -> Duration {
            try (0..<7).map { _ in try clock.measure { guard case .done = try change() else { Issue.record("refused"); return } } }.sorted()[3]
        }
        let all = try time { try setup.run([.put(rules, gone: [], order: nil)], isShown: true) { true } }
        var on = false
        let one = try time { on.toggle(); return try setup.run([.switchRules([rules[9].id], on: on, isOwn: false)]) { true } }
        let many = try time { try setup.run([.changeRules(rules)]) { true } }
        let count = clock.measure { setup.countMatches(Dictionary(uniqueKeysWithValues: rules.prefix(40).map { ($0.id, (1, Date())) })) }
        print("rules in the library: one \(one), all put \(all), all changed \(many), 40 counted \(count)")
        #expect(setup.count(.rules) == 2_200)
    }
}
