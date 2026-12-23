import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Detection policies") struct DetectionPolicyModelTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.groups = [RuleGroup(name: "My Rules")]
        return m
    }

    private func finding(_ kind: SecurityAlertKind, _ entity: String, _ severity: AlertSeverity = .warning) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: severity, message: "m", entity: entity, appNames: ["App"], occurredAt: now)
    }

    @Test func aPriorityReplacesTheDetectorsSeverity() throws {
        let m = try model()
        m.setDetectionPolicy(.init(priority: .critical), for: .beacon)
        let out = m.applyDetectionPriorities([finding(.beacon, "a.example"), finding(.dga, "b.example")])
        #expect(out.map(\.severity) == [.critical, .warning])
    }

    @Test func blockingDeniesExactlyTheHostOnceAndAsUnapproved() throws {
        let m = try model()
        m.setDetectionPolicy(.init(block: .day), for: .beacon)
        m.reactToFindings([finding(.beacon, "c2.bad.example")], now: now)
        let rule = try #require(m.rules.first)
        #expect(rule.action == .deny && rule.condition.server == .host("c2.bad.example") && rule.isUnapproved)
        #expect(rule.lifetime == .until(now.addingTimeInterval(86_400)))
        m.deleteRule(rule.id)
        m.reactToFindings([finding(.beacon, "c2.bad.example")], now: now.addingTimeInterval(60))
        #expect(m.rules.isEmpty, "a rule the user removed does not come back for the same finding")
    }

    @Test(arguments: ["192.168.1.1", "127.0.0.1", "printer.local", "router", "app:thing", "/Users/x/file"])
    func neverBlocksTheLocalNetworkOrThingsThatAreNotHosts(_ entity: String) throws {
        let m = try model()
        m.setDetectionPolicy(.init(block: .forever), for: .beacon)
        m.reactToFindings([finding(.beacon, entity)], now: now)
        #expect(m.rules.isEmpty)
    }

    @Test func aKindAboutAProcessNeverBlocks() throws {
        let m = try model()
        m.setDetectionPolicy(.init(block: .forever), for: .shadowAI)
        m.reactToFindings([finding(.shadowAI, "api.example.com")], now: now)
        #expect(m.rules.isEmpty)
    }

    @Test func turningADetectionOffIgnoresItsKind() throws {
        let m = try model()
        m.setDetectionEnabled(.dga, false)
        #expect(!m.isDetectionEnabled(.dga) && m.settings.alertsIgnoredKinds == ["dga"])
        m.setDetectionEnabled(.dga, true)
        #expect(m.isDetectionEnabled(.dga))
    }

    @Test func policiesSurviveARestart() async throws {
        let store = try Store(location: .memory)
        let m = AppModel(store: store)
        m.setDetectionPolicy(.init(priority: .info, block: .day, notify: true, webhook: true), for: .dga)
        await m.flushPersistence()
        let raw = try #require(try await store.setting(StoreKey.detectionPolicies))
        let back = try JSONDecoder().decode([String: DetectionPolicy].self, from: Data(raw.utf8))
        #expect(back["dga"] == DetectionPolicy(priority: .info, block: .day, notify: true, webhook: true))
        m.setDetectionPolicy(DetectionPolicy(), for: .dga)
        #expect(m.detectionPolicies.isEmpty)
    }


    private func capturing(_ analyzer: String = "", hosts: [String]) throws -> (AppModel, URL) {
        let m = try model()
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("capture-\(UUID().uuidString)", isDirectory: true)
        m.useCaptures(in: folder)
        m.clock = { [now] in now }
        m.updateSettings(by: .user) { $0.detonationAnalyzerPath = analyzer }
        let app = AppIdentity(name: "App", bundleID: "com.example.app", path: "/Applications/App.app", signing: .developer("Example"))
        m.connections = ConnectionList(hosts.map { host in
            Connection(id: host, app: app, endpoint: Endpoint(host: host, ip: "203.0.113.5", port: 443, transport: .tcp),
                                            direction: .outgoing, interface: .wifi, state: .closed, firstSeen: now, lastSeen: now,
                                            verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
        })
        return (m, folder)
    }

    @Test func aNewFindingIsCapturedAndAnalyzedOnce() async throws {
        let (m, folder) = try capturing("/bin/echo", hosts: ["c2.example"])
        defer { try? FileManager.default.removeItem(at: folder) }
        let found = finding(.beacon, "c2.example")
        m.reactToFindings([found], now: now)
        #expect(m.captureTask == nil, "off by default")
        m.setDetectionPolicy(.init(capture: true), for: .beacon)
        m.reactToFindings([found, finding(.beacon, "unseen.example")], now: now)
        await m.captureTask?.value
        let handoff = try #require(m.handoffs[found.id])
        #expect(handoff.report?.exitCode == 0 && handoff.report?.output.contains(handoff.capture.lastPathComponent) == true)
        #expect(m.handoffs.count == 1, "nothing recorded, nothing captured")
        #expect(m.lastError == nil)
        m.reactToFindings([found], now: now.addingTimeInterval(60))
        #expect(m.captureTask == nil)
        let next = try model()
        next.useCaptures(in: folder)
        #expect(next.handoffs[found.id] == handoff)
        next.clearHistory()
        #expect(next.handoffs.isEmpty && !FileManager.default.fileExists(atPath: handoff.capture.path))
    }

    @Test func switchingItOffDropsWhatWaitsAndADayHasALimit() async throws {
        let hosts = (0..<130).map { "h\($0).example" }
        let (m, folder) = try capturing(hosts: hosts)
        defer { try? FileManager.default.removeItem(at: folder) }
        let found = hosts.map { finding(.beacon, $0) }
        m.setDetectionPolicy(.init(capture: true), for: .beacon)
        m.reactToFindings(found, now: now)
        m.setDetectionPolicy(.init(), for: .beacon)
        await m.captureTask?.value
        #expect(m.handoffs.isEmpty)
        m.setDetectionPolicy(.init(capture: true), for: .beacon)
        for _ in 0..<8 {
            m.reactToFindings(found, now: now)
            await m.captureTask?.value
        }
        #expect(m.handledReactions.count == AppModel.capturesPerDay)
        m.clearHistory()
        #expect(m.handledReactions.isEmpty, "they name hosts")
    }

    @Test func aFindingWithoutAFlowIsTriedAgainLater() async throws {
        let (m, folder) = try capturing(hosts: [])
        defer { try? FileManager.default.removeItem(at: folder) }
        m.setDetectionPolicy(.init(capture: true), for: .beacon)
        let found = finding(.beacon, "c2.example")
        m.reactToFindings([found], now: now)
        await m.captureTask?.value
        #expect(m.handoffs.isEmpty)
        m.connections = try capturing(hosts: ["c2.example"]).0.connections
        m.reactToFindings([found], now: now.addingTimeInterval(60))
        #expect(m.captureTask == nil, "not on every pass")
        m.reactToFindings([found], now: now.addingTimeInterval(601))
        await m.captureTask?.value
        #expect(m.handoffs[found.id] != nil)
    }

    @Test func aClickDuringTheAutomaticCaptureDoesNotWriteTheSameFile() async throws {
        let (m, folder) = try capturing("/bin/echo", hosts: ["c2.example"])
        defer { try? FileManager.default.removeItem(at: folder) }
        m.setDetectionPolicy(.init(capture: true), for: .beacon)
        let found = finding(.beacon, "c2.example")
        m.reactToFindings([found], now: now)
        m.capturingID = found.id
        await m.handOff(found)
        #expect(m.handoffs[found.id] == nil)
        await m.captureTask?.value
        #expect(m.handoffs[found.id]?.report?.exitCode == 0)
    }

    @Test func withoutAnAnalyzerOrWithAnAppTheFlowsAreOnlySaved() async throws {
        for analyzer in ["", "/Applications/Some Analyzer.app"] {
            let (m, folder) = try capturing(analyzer, hosts: ["c2.example"])
            defer { try? FileManager.default.removeItem(at: folder) }
            m.setDetectionPolicy(.init(capture: true), for: .beacon)
            m.reactToFindings([finding(.beacon, "c2.example")], now: now)
            await m.captureTask?.value
            let handoff = try #require(m.handoffs.values.first)
            #expect(handoff.report == nil && !handoff.isRunning && FileManager.default.fileExists(atPath: handoff.capture.path))
        }
    }

    @Test func aFloodWaitsForNoMoreThanTheFolderKeeps() async throws {
        let hosts = (0..<30).map { "h\($0).example" }
        let (m, folder) = try capturing(hosts: hosts)
        defer { try? FileManager.default.removeItem(at: folder) }
        m.setDetectionPolicy(.init(capture: true), for: .beacon)
        m.reactToFindings(hosts.map { finding(.beacon, $0) }, now: now)
        #expect(m.captureQueue.count == Detonation.maxFiles)
        await m.captureTask?.value
        #expect(m.handoffs.count == Detonation.maxFiles)
        m.reactToFindings(hosts.map { finding(.beacon, $0) }, now: now)
        await m.captureTask?.value
        #expect(hosts.allSatisfy { m.handledReactions["capture:" + finding(.beacon, $0).id] != nil })
    }

    @Test func aPolicySavedBeforeCaptureExistedStillReads() throws {
        let old = #"{"block":"day","notify":true,"webhook":false}"#
        #expect(try JSONDecoder().decode(DetectionPolicy.self, from: Data(old.utf8)) == DetectionPolicy(block: .day, notify: true))
    }
}
