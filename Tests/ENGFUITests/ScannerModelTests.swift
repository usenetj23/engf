import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Scanners") struct ScannerModelTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.infrastructureAddresses = { ["192.168.1.1"] }
        m.macAddresses = { [IPAddress("198.51.100.20")!, IPAddress("2001:db8::20")!] }
        return m
    }

    private func scan(_ ip: String) -> ThreatPattern {
        var p = ThreatPattern(kind: .portScan, entity: ip, detail: "4 ports", firstSeen: Date(), lastSeen: Date(), occurrences: 4)
        p.isInbound = true
        return p
    }

    @Test func aDetectedScannerIsListedWithoutBlocking() throws {
        let m = try model()
        m.listScanners([scan("192.168.1.50")])
        let rule = try #require(m.scannerRule(for: "192.168.1.50"))
        #expect(!rule.isEnabled && rule.action == .deny && rule.condition.direction == .both)
        #expect(m.profiles.allSatisfy { $0.enabledGroupIDs.contains(Scanners.groupID) })
    }

    @Test func automaticBlockingIsTemporaryAndSparesTheRouter() throws {
        let m = try model()
        let patterns = [scan("192.168.1.50"), scan("192.168.1.1")]
        m.listScanners(patterns)
        m.blockScanners(patterns, policy: AutoBlockPolicy(enabled: true, ttlSeconds: 900), now: Date())
        let rule = try #require(m.scannerRule(for: "192.168.1.50"))
        #expect(rule.isEnabled)
        if case .until = rule.lifetime {} else { Issue.record("an automatic block must expire") }
        #expect(m.scannerRule(for: "192.168.1.1") == nil)
    }

    private func probe(_ m: AppModel, ports: [UInt16], from ip: String = "203.0.113.7", at date: Date) {
        for (place, port) in ports.enumerated() {
            let endpoint = Endpoint(host: nil, ip: ip, port: 50_000, transport: .tcp, localPort: port)
            m.handle(.opened(Connection(app: T.browser, endpoint: endpoint, direction: .incoming,
                                        firstSeen: date.addingTimeInterval(Double(place + 1 - ports.count)),
                                        verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test"))))
        }
        m.refreshConnections()
    }

    @Test func aScannerWhoseScanWentOnInTheSamePassIsBlocked() throws {
        let m = try model(), now = Date()
        m.updateSettings(by: .user) { $0.attackPatternAutoBlockEnabled = true }
        probe(m, ports: [22, 445, 548, 5_900, 3_389, 8_080], at: now)
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        let rule = try #require(m.scannerRule(for: "203.0.113.7"))
        #expect(rule.isEnabled)
        if case .until = rule.lifetime {} else { Issue.record("an automatic block must expire") }
    }

    @Test func aScannerWithOneNormalPatternIsBlockedForTheOther() throws {
        let m = try model(), now = Date(), ip = "203.0.113.7"
        m.updateSettings(by: .user) { $0.attackPatternAutoBlockEnabled = true }
        let normal = SecurityAlert(kind: .portScan, severity: .warning, message: "", entity: ip, appNames: [], occurredAt: now)
        for _ in 0..<AlertFeedbackLedger.suppressAfter { m.alertFeedback.mark(normal, at: now) }
        probe(m, ports: [22, 445, 548, 5_900], at: now.addingTimeInterval(-10))
        probe(m, ports: Array(repeating: 22, count: 25), at: now)
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        #expect(Set(m.patternEngine.confirmedPatterns.map(\.kind)) == [.portScan, .bruteForce])
        #expect(try #require(m.scannerRule(for: ip)).isEnabled)
    }

    private func pass(_ m: AppModel, ports: [UInt16] = [22, 445, 548, 5_900], blocks: Bool, at now: Date) {
        m.updateSettings(by: .user) { $0.attackPatternAutoBlockEnabled = blocks }
        if !ports.isEmpty { probe(m, ports: ports, at: now) }
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
    }

    private func isBlocked(_ m: AppModel) throws -> Bool { try #require(m.scannerRule(for: "203.0.113.7")).isEnabled }

    @Test func aScannerListedWithoutBlockingIsBlockedOnceBlockingIsSwitchedOn() throws {
        let m = try model(), now = Date()
        pass(m, blocks: false, at: now.addingTimeInterval(-30))
        #expect(try !isBlocked(m))
        pass(m, ports: [23, 446, 549, 5_901], blocks: true, at: now)
        #expect(try isBlocked(m))
    }

    @Test func aListedScannerThatGoesOnIsBlocked() throws {
        let m = try model(), now = Date()
        m.listScanners([scan("203.0.113.7")])
        pass(m, blocks: true, at: now)
        #expect(try isBlocked(m))
    }

    @Test func aScannerListedOnOldEvidenceIsBlockedWhenItReturns() throws {
        let m = try model(), now = Date()
        m.updateSettings(by: .user) { $0.attackPatternAutoBlockEnabled = true }
        probe(m, ports: [22, 445, 548, 5_900], at: now.addingTimeInterval(-7_200))
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        #expect(try !isBlocked(m))
        pass(m, ports: [23, 446, 549, 5_901], blocks: true, at: now)
        #expect(try isBlocked(m))
    }

    @Test func aRuleFromElsewhereIsNotTurnedOn() async throws {
        let from = try model()
        from.listScanners([scan("203.0.113.7")])
        let listed = try #require(from.scannerRule(for: "203.0.113.7"))
        #expect(listed.modifiedAt == nil)
        let backup = try SettingsBackup.decode(try await from.backupData()), archive = try from.exportRulesJSON()

        let restored = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        try await restored.restoreBackup(backup)
        let again = AppModel(store: restored.store, evaluator: CachedRuleEvaluator())
        await again.load()
        let merged = try model(), replaced = try model(), pasted = try model(), added = try model()
        try merged.importRules(from: archive)
        try replaced.importRules(from: archive, mode: .replace)
        pasted.listScanners([scan("203.0.113.8")])
        pasted.pasteRules([listed], anchor: nil)
        added.addRule(listed)
        for m in [again, merged, replaced, pasted, added] {
            m.infrastructureAddresses = { [] }
            m.macAddresses = { [] }
            pass(m, blocks: true, at: Date())
            #expect(try !isBlocked(m))
        }
    }

    @Test func aLinkLocalAddressOfThisMacIsListedAndNotBlocked() throws {
        let m = try model(), now = Date()
        m.macAddresses = { [IPAddress("fe80::20")!] }
        m.updateSettings(by: .user) { $0.attackPatternAutoBlockEnabled = true }
        for ip in ["fe80::20", "fe80::1"] { probe(m, ports: [22, 445, 548, 5_900], from: ip, at: now) }
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        #expect(m.scannerRule(for: "fe80::20")?.isEnabled == false && m.scannerRule(for: "fe80::1")?.isEnabled == true)
        #expect(!NeighbourTable.ownAddresses(onNetworks: true).contains(IPAddress("fe80::1%lo0")!))
        #expect(NeighbourTable.ownAddresses(onNetworks: true).isSuperset(of: NeighbourTable.ownAddresses().filter { !$0.isLinkLocal }))
    }

    @Test func thisMacIsNeverBlockedAutomatically() throws {
        let m = try model(), now = Date()
        m.updateSettings(by: .user) { $0.attackPatternAutoBlockEnabled = true }
        for (own, other) in [("198.51.100.20", "198.51.100.21"), ("2001:db8::20", "2001:db8::21")] {
            for ip in [own, other] { probe(m, ports: [22, 445, 548, 5_900], from: ip, at: now) }
            _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
            #expect(m.scannerRule(for: own) == nil && m.scannerRule(for: other)?.isEnabled == true)
        }
        for ip in ["198.51.100.20", "198.51.100.22"] {
            m.handle(.opened(Connection(app: T.browser, endpoint: Endpoint(host: nil, ip: ip, port: 3_389, transport: .tcp),
                                        connectionCount: 30, firstSeen: now, verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test"))))
        }
        m.refreshConnections()
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        let blocked = m.rules.filter { $0.name.hasPrefix(ConfigurationUsage.autoBlockNamePrefix) }.map(\.name)
        #expect(blocked.count == 1 && blocked.first?.contains("198.51.100.22") == true)
    }

    @Test func aScannerIsOnlyListedWhileAutomaticBlockingIsOff() throws {
        let m = try model(), now = Date()
        probe(m, ports: [22, 445, 548, 5_900, 3_389, 8_080], at: now)
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        #expect(try #require(m.scannerRule(for: "203.0.113.7")).isEnabled == false)
    }

    @Test func aScannerTheUserAllowsStaysAllowedWhenItGoesOn() throws {
        let m = try model(), now = Date()
        m.updateSettings(by: .user) { $0.attackPatternAutoBlockEnabled = true }
        probe(m, ports: [22, 445, 548, 5_900], at: now.addingTimeInterval(-10))
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        m.setScannerBlock(try #require(m.scannerRule(for: "203.0.113.7")).id, .never)
        probe(m, ports: [3_389, 8_080], at: now)
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        #expect(try #require(m.scannerRule(for: "203.0.113.7")).isEnabled == false)
    }

    @Test func countersLeaveWithTheirConnections() throws {
        let m = try model(), now = Date()
        m.updateSettings { $0.historyRetentionDays = 1 }
        func see(_ ports: [UInt16]) -> Int {
            probe(m, ports: ports, at: now)
            _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
            return m.patternEngine.connectionCount
        }
        #expect(see([22, 445]) > 0)
        m.housekeeping(now.addingTimeInterval(3 * 86_400))
        #expect(m.connections.isEmpty && m.patternEngine.connectionCount == 0)
        #expect(see([22, 445]) > 0)
        m.removeFromHistory(Array(m.connections))
        #expect(m.patternEngine.connectionCount == 0)
        #expect(see([22, 445]) > 0)
        m.clearHistory()
        #expect(m.patternEngine.connectionCount == 0)
    }

    private func undoable() throws -> AppModel {
        let m = try model()
        m.isLoaded = true
        m.observeRuleChange()
        return m
    }

    private func expectOneRuleEach(_ m: AppModel) throws {
        #expect(Set(m.rules.map(\.id)).count == m.rules.count)
        let group = try #require(m.group(id: Scanners.groupID))
        if !m.rules(in: group).isEmpty { m.moveRules(in: group, fromOffsets: [0], toOffset: 1) }
    }

    private func add(_ m: AppModel, _ host: String) throws {
        let group = try #require(m.defaultGroup)
        #expect(m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host(host)), groupID: group.id)) != nil)
    }

    private func has(_ m: AppModel, _ host: String) -> Bool { m.rules.contains { $0.condition.server == .host(host) } }

    private func scannerRules(_ m: AppModel) -> [Rule] { m.rules.filter { $0.groupID == Scanners.groupID } }

    @Test func undoPassesOverAnAutomaticBlock() throws {
        let m = try undoable(), now = Date()
        try add(m, "a.example")
        pass(m, blocks: false, at: now.addingTimeInterval(-30))
        pass(m, ports: [23, 446, 549, 5_901], blocks: true, at: now.addingTimeInterval(-10))
        #expect(try isBlocked(m))
        #expect(m.undoRuleTitle == "added 1 rule")
        m.undoRuleChange()
        #expect(try isBlocked(m) && !has(m, "a.example"))
        #expect(m.undoRuleTitle == nil && m.redoRuleTitle == "added 1 rule")
        m.listScanners([scan("203.0.113.8")])
        m.redoRuleChange()
        #expect(try isBlocked(m) && has(m, "a.example") && scannerRules(m).count == 2)
        try expectOneRuleEach(m)
    }

    @Test func undoPassesOverABlockOfAPolicy() throws {
        let m = try undoable(), group = try #require(m.defaultGroup)
        try add(m, "a.example")
        m.setDetectionPolicy(.init(block: .forever), for: .beacon)
        m.reactToFindings([SecurityAlert(kind: .beacon, severity: .warning, message: "m", entity: "bad.example", appNames: [], occurredAt: Date())], now: Date())
        #expect(has(m, "bad.example") && m.undoRuleTitle == "added 1 rule")
        m.undoRuleChange()
        #expect(has(m, "bad.example") && !has(m, "a.example"))
        let block = try #require(m.rules.first { $0.condition.server == .host("bad.example") })
        #expect(m.deleteRule(block.id) && m.undoRuleTitle == "deleted 1 rule")
        m.changeRulesUnasked { m.block(.host("bad.example"), lifetime: .forever, unapproved: true) }
        m.undoRuleChange()
        #expect(m.rules.filter { $0.condition.server == .host("bad.example") }.map(\.id) == [block.id])
        #expect(group.id == block.groupID)
    }

    @Test func redoOfABlockLeavesOneRuleForTheAddress() throws {
        let m = try undoable(), now = Date()
        m.blockAddress("203.0.113.7", for: nil)
        let own = try #require(m.scannerRule(for: "203.0.113.7")).id
        m.undoRuleChange()
        #expect(m.scannerRule(for: "203.0.113.7") == nil)
        pass(m, blocks: true, at: now)
        #expect(try isBlocked(m) && m.redoRuleTitle != nil)
        m.redoRuleChange()
        #expect(scannerRules(m).map(\.id) == [own])
        #expect(m.scannerRule(for: "203.0.113.7")?.lifetime == .forever)
        try expectOneRuleEach(m)
    }

    @Test func undoOfNeverBlockIsOneStep() throws {
        let m = try undoable(), now = Date()
        try add(m, "a.example")
        pass(m, blocks: true, at: now.addingTimeInterval(-10))
        m.setScannerBlock(try #require(m.scannerRule(for: "203.0.113.7")).id, .never)
        m.undoRuleChange()
        pass(m, ports: [23, 446, 549, 5_901], blocks: true, at: now)
        #expect(try isBlocked(m) && m.undoRuleTitle == "added 1 rule")
        m.redoRuleChange()
        #expect(try !isBlocked(m) && scannerRules(m).count == 1)
        m.undoRuleChange(); m.undoRuleChange()
        #expect(!has(m, "a.example"))
        try expectOneRuleEach(m)
    }

    @Test func undoOfNeverBlockForAListedOneListsItAgain() throws {
        let m = try undoable(), now = Date()
        m.listScanners([scan("203.0.113.7")])
        m.setScannerBlock(try #require(m.scannerRule(for: "203.0.113.7")).id, .never)
        try add(m, "a.example")
        m.undoRuleChange()
        #expect(m.scannerRule(for: "203.0.113.7").map(Scanners.isOnlyListed) == false, "something else was taken back")
        m.undoRuleChange()
        #expect(m.scannerRule(for: "203.0.113.7").map(Scanners.isOnlyListed) == true)
        pass(m, blocks: true, at: now)
        #expect(try isBlocked(m))
        m.redoRuleChange()
        #expect(try !isBlocked(m) && scannerRules(m).count == 1)
    }

    @Test func ofAPairOfEqualIDsTheStricterStays() throws {
        let m = try model()
        for ip in ["203.0.113.7", "203.0.113.8"] { m.blockAddress(ip, for: 60) }
        var twin = try #require(m.scannerRule(for: "203.0.113.7"))
        (twin.isEnabled, twin.lifetime) = (false, .forever)
        m.rules.append(twin)
        #expect(m.scannerRule(for: "203.0.113.7")?.isEnabled == true)
        m.moveRules(in: try #require(m.group(id: Scanners.groupID)), fromOffsets: [1], toOffset: 0)
        #expect(m.rules(in: try #require(m.group(id: Scanners.groupID))).count == 2)
        _ = m.ruleTrafficSummary()
        let read = try RulesArchive.decode(m.exportRulesJSON()).rules.filter { $0.groupID == Scanners.groupID }
        #expect(read.count == 2 && read.allSatisfy(\.isEnabled))
    }

    @Test func undoTakesABlockOfThePersonBack() throws {
        let m = try undoable(), now = Date()
        m.listScanners([scan("203.0.113.7"), scan("203.0.113.8")])
        try add(m, "a.example")
        m.blockAddress("203.0.113.7", for: 86_400)
        m.undoRuleChange()
        #expect(try !isBlocked(m))
        try expectOneRuleEach(m)
        #expect(m.scannerRule(for: "203.0.113.8").map(Scanners.isOnlyListed) == true)
        m.undoRuleChange()
        #expect(!has(m, "a.example"))
        pass(m, blocks: true, at: now)
        #expect(try !isBlocked(m))
    }

    private func problems(_ m: AppModel) -> [String] { ConfigurationValidator.problems(in: m.engineConfiguration) }

    @Test(arguments: [false, true])
    func undoOfTheFirstBlockKeepsTheGroupOfAnotherAddress(isBlocked: Bool) throws {
        let m = try undoable(), now = Date()
        m.blockAddress("203.0.113.9", for: nil)
        if isBlocked { pass(m, blocks: true, at: now) } else { m.listScanners([scan("203.0.113.7")]) }
        m.undoRuleChange()
        #expect(scannerRules(m).map(\.name) == ["Scanner 203.0.113.7"] && m.group(id: Scanners.groupID) != nil)
        #expect(try self.isBlocked(m) == isBlocked)
        #expect(m.profiles.allSatisfy { $0.enabledGroupIDs.contains(Scanners.groupID) })
        pass(m, ports: [23, 446, 549, 5_901], blocks: true, at: now)
        #expect(try self.isBlocked(m) && problems(m).isEmpty)
        _ = try RulesArchive.decode(m.exportRulesJSON())
        m.redoRuleChange()
        #expect(scannerRules(m).count == 2 && problems(m).isEmpty)
        try expectOneRuleEach(m)
    }

    @Test func undoKeepsTheListOfATemporaryRule() throws {
        let m = try undoable(), group = try #require(m.defaultGroup)
        let list = m.addHostGroup(name: "Own", entries: ["a.example"])
        #expect(m.undoRuleTitle == "changed groups")
        m.addRule(Rule(action: .deny, condition: RuleCondition(server: .group(list.id)), lifetime: .until(Date().addingTimeInterval(600)), groupID: group.id))
        m.undoRuleChange()
        #expect(m.hostGroups.contains { $0.id == list.id } && m.rules.count == 1 && problems(m).isEmpty)
    }

    @Test(arguments: [ScannerBlock.permanent, .never])
    func aBlockMadeLastingBecomesTheTimedOneAgain(block: ScannerBlock) throws {
        let m = try undoable(), now = Date()
        pass(m, blocks: true, at: now)
        let timed = try #require(m.scannerRule(for: "203.0.113.7"))
        m.setScannerBlock(timed.id, block)
        #expect(m.undoRuleTitle == "changed 1 rule")
        m.undoRuleChange()
        #expect(scannerRules(m) == [timed] && m.syncTombstones.isEmpty && m.undoRuleTitle == nil)
        m.redoRuleChange()
        let again = try #require(m.scannerRule(for: "203.0.113.7"))
        #expect(again.id == timed.id && again.lifetime == .forever && again.isEnabled == (block == .permanent))
        m.undoRuleChange()
        #expect(scannerRules(m) == [timed])
    }

    @Test func aBlockForATimeIsDoneAgain() throws {
        let m = try undoable()
        m.listScanners([scan("203.0.113.7")])
        m.blockAddress("203.0.113.7", for: 86_400)
        let blocked = try #require(m.scannerRule(for: "203.0.113.7"))
        #expect(m.undoRuleTitle == "changed 1 rule")
        m.undoRuleChange()
        #expect(try !isBlocked(m))
        m.redoRuleChange()
        #expect(scannerRules(m) == [blocked] && m.syncTombstones.isEmpty)
    }

    @Test func undoOfADeletionLeavesTheBlockThatRuns() throws {
        let m = try undoable(), now = Date()
        m.listScanners([scan("203.0.113.7")])
        let listed = try #require(m.scannerRule(for: "203.0.113.7"))
        #expect(m.deleteRule(listed.id))
        pass(m, blocks: true, at: now)
        let running = scannerRules(m)
        #expect(try isBlocked(m) && running.first?.id != listed.id)
        m.undoRuleChange()
        #expect(scannerRules(m) == running)
        m.redoRuleChange()
        #expect(scannerRules(m) == running)
        m.setScannerBlock(running[0].id, .never)
        #expect(m.deleteRule(running[0].id))
        m.blockScanners([scan("203.0.113.7")], policy: AutoBlockPolicy(enabled: true), now: now)
        #expect(try isBlocked(m))
        m.undoRuleChange()
        #expect(try !isBlocked(m) && scannerRules(m).count == 1)
    }

    private struct Steps: RandomNumberGenerator {
        var state: UInt64

        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = (state ^ (state >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
    }

    @Test func undoOfADeletionAndOfALastingBlockLeavesOneRule() throws {
        let m = try undoable(), now = Date()
        m.blockScanners([scan("203.0.113.7")], policy: AutoBlockPolicy(enabled: true), now: now)
        let timed = try #require(m.scannerRule(for: "203.0.113.7"))
        m.setScannerBlock(timed.id, .permanent)
        #expect(m.deleteRule(timed.id))
        m.listScanners([scan("203.0.113.7")])
        m.undoRuleChange()
        m.undoRuleChange()
        #expect(scannerRules(m) == [timed])
    }

    @Test func undoOfADeletionAfterTheEndOfTheBlock() throws {
        let m = try undoable(), now = Date()
        m.listScanners([scan("203.0.113.7")])
        let listed = try #require(m.scannerRule(for: "203.0.113.7"))
        #expect(m.deleteRule(listed.id))
        m.blockScanners([scan("203.0.113.7")], policy: AutoBlockPolicy(enabled: true), now: now)
        m.clock = { now.addingTimeInterval(400 * 86_400) }
        m.undoRuleChange()
        #expect(scannerRules(m).map(\.id) == [listed.id])
    }

    @Test func undoLeavesOneRuleOfABlockThatWasLengthened() async throws {
        let m = try undoable(), now = Date()
        m.setDetectionPolicy(.init(block: .day), for: .beacon)
        m.setDetectionPolicy(.init(block: .forever), for: .dnsTunnel)
        func find(_ kind: SecurityAlertKind) {
            m.reactToFindings([SecurityAlert(kind: kind, severity: .warning, message: "m", entity: "bad.example", appNames: [], occurredAt: now)], now: now)
        }
        find(.beacon)
        try add(m, "a.example")
        find(.dnsTunnel)
        let block = try #require(m.rules.first { $0.condition.server == .host("bad.example") })
        #expect(block.lifetime == .forever)
        m.undoRuleChange()
        #expect(m.rules.map(\.id) == [block.id] && m.rules.first?.lifetime == .forever)
        await m.flushPersistence()
        #expect(try await m.store.loadConfiguration().rules.map(\.lifetime) == [.forever])
        m.redoRuleChange()
        #expect(m.rules.count == 2 && has(m, "a.example") && has(m, "bad.example"))
    }

    @Test(arguments: UInt64(1)...60)
    func undoInAnyOrder(seed: UInt64) async throws {
        var random = Steps(state: seed)
        let m = try undoable(), now = Date(), addresses = (1...3).map { "203.0.113.\($0)" }, hosts = ["a.example", "b.example"]
        m.setDetectionPolicy(.init(block: .day), for: .beacon)
        m.setDetectionPolicy(.init(block: .forever), for: .dnsTunnel)
        var done: [String] = []
        for _ in 0..<60 {
            let ip = addresses.randomElement(using: &random)!, host = hosts.randomElement(using: &random)!, rule = m.scannerRule(for: ip)
            let running = scannerRules(m).filter { $0.isEnabled && $0.lifetime != .forever }
            let policyBlocks = m.rules.filter { $0.isEnabled && $0.name.hasPrefix(ConfigurationUsage.autoBlockNamePrefix) }
            let step = Int.random(in: 0..<12, using: &random)
            var isStepBack = false
            switch step {
            case 0: m.listScanners([scan(ip)])
            case 1, 2: m.blockScanners([scan(ip)], policy: AutoBlockPolicy(enabled: true), now: now)
            case 3: m.reactToFindings([SecurityAlert(kind: Bool.random(using: &random) ? .beacon : .dnsTunnel, severity: .warning, message: "m", entity: "bad." + host, appNames: [], occurredAt: now)], now: now)
            case 4: m.blockAddress(ip, for: Bool.random(using: &random) ? nil : 86_400)
            case 5: if let rule { m.setScannerBlock(rule.id, .never) }
            case 6: if let rule = m.rules.randomElement(using: &random) { m.deleteRule(rule.id) }
            case 7: try add(m, host)
            case 8: if let rule = m.rules.randomElement(using: &random) { m.toggleRule(rule.id) }
            case 9, 10: m.undoRuleChange(); isStepBack = true
            default: m.redoRuleChange(); isStepBack = true
            }
            done.append("\(step) \(ip.suffix(1)) \(host.prefix(1))")
            let told = Comment(rawValue: done.joined(separator: ", ")), groups = Set(m.groups.map(\.id))
            #expect(m.rules.allSatisfy { groups.contains($0.groupID) } && problems(m).isEmpty, told)
            #expect(Set(m.rules.map(\.id)).count == m.rules.count, told)
            #expect(addresses.allSatisfy { ip in scannerRules(m).count { $0.name.hasSuffix(ip) } <= 1 }, told)
            guard isStepBack else { continue }
            for block in running {
                let left = scannerRules(m).first { $0.condition == block.condition }
                #expect(left.map { $0.isEnabled || $0.modifiedAt != nil } == true, told)
            }
            for block in policyBlocks where step != 11 {
                #expect(m.rules.contains { $0.condition == block.condition && ($0.isEnabled || $0.modifiedAt != nil) }, told)
            }
        }
        await m.flushPersistence()
        let anew = try Store(location: .memory), saved = try await m.store.loadConfiguration()
        try await anew.save(rules: m.rules)
        let expected = try await anew.loadConfiguration().rules
        #expect(Set(saved.rules) == Set(expected) && saved.rules.count == m.rules.count && expected.count == m.rules.count && Set(saved.groups) == Set(m.groups))
    }

    @Test(arguments: ["switch", "bulk", "editor", "engfctl", "earlier version"])
    func aBlockSwitchedOffStaysOffPastItsEnd(way: String) async throws {
        var m = try model()
        let now = Date()
        pass(m, blocks: true, at: now.addingTimeInterval(-10))
        var rule = try #require(m.scannerRule(for: "203.0.113.7"))
        #expect(rule.isEnabled && rule.lifetime != .forever)
        switch way {
        case "switch": m.toggleRule(rule.id)
        case "bulk": m.setRulesEnabled([rule.id], false)
        case "editor":
            rule.isEnabled = false
            m.updateRule(rule)
        case "engfctl": _ = try m.controlRules(ControlCall(path: ["rules", "disable"], arguments: [rule.id.uuidString]), payload: nil, short: nil)
        default:
            rule.isEnabled = false
            rule.modifiedAt = now
            await m.flushPersistence()
            try await m.store.save(rules: [rule])
            m = AppModel(store: m.store, evaluator: CachedRuleEvaluator())
            await m.load()
            m.infrastructureAddresses = { [] }
            m.macAddresses = { [] }
        }
        m.endExpiredRules(at: now.addingTimeInterval(400 * 86_400))
        #expect(try !isBlocked(m))
        pass(m, ports: [23, 446, 549, 5_901], blocks: true, at: now)
        #expect(try !isBlocked(m))
    }

    @Test func offForOneThatIsOnlyListedIsAChoice() throws {
        let m = try model(), now = Date()
        m.listScanners([scan("203.0.113.7")])
        let rule = try #require(m.scannerRule(for: "203.0.113.7"))
        m.setRuleEnabled(rule.id, false, by: .app)
        #expect(m.rule(id: rule.id).map(Scanners.isOnlyListed) == true)
        m.setRuleEnabled(rule.id, false)
        pass(m, blocks: true, at: now)
        #expect(try !isBlocked(m))
    }

    @Test func neverBlockSurvivesTheNextDetection() throws {
        let m = try model()
        m.blockAddress("203.0.113.7", for: nil)
        let rule = try #require(m.scannerRule(for: "203.0.113.7"))
        #expect(rule.isEnabled && rule.lifetime == .forever)
        m.setScannerBlock(rule.id, .never)
        m.blockScanners([scan("203.0.113.7")], policy: AutoBlockPolicy(enabled: true), now: Date())
        #expect(m.scannerRule(for: "203.0.113.7")?.isEnabled == false)
        #expect(m.rules.filter { $0.groupID == Scanners.groupID }.count == 1)
    }

    @Test func probingSeveralLocalServicesIsAScanEvenFromTheLocalNetwork() throws {
        let m = try model(), now = Date()
        probe(m, ports: [22, 445, 548, 5_900], from: "192.168.1.50", at: now)
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        #expect(m.patternEngine.confirmedPatterns.map(\.kind) == [.portScan] && m.patternEngine.confirmedPatterns.first?.isInbound == true)
    }
}
