import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Imported lists, AI review, profile schedules and changed programs") struct RoadmapExtrasTests {
    private static let built = String(repeating: "1", count: 40)
    private static let rebuilt = String(repeating: "2", count: 40)

    private static func tool(_ hash: String) -> AppIdentity {
        AppIdentity(name: "node", path: "/opt/homebrew/bin/node", signing: CodeSigning(kind: .adHoc, cdhash: hash))
    }

    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    private func setModified(_ url: URL, _ date: Date) throws {
        try FileManager.default.setAttributes([.modificationDate: date], ofItemAtPath: url.path)
    }


    @Test func anImportedListIsReadAgainOnlyWhenItsFileIsSavedAgain() async throws {
        let m = try model()
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("engf-list-\(UUID().uuidString).txt")
        defer { try? FileManager.default.removeItem(at: url) }
        try "ads.example\n".write(to: url, atomically: true, encoding: .utf8)
        let id = try await m.importBlocklist(url: url).id
        func entries() -> [String] { m.blocklists.first { $0.id == id }?.entries.map(\.value) ?? [] }

        try "ads.example\ntrack.example\n".write(to: url, atomically: true, encoding: .utf8)
        try setModified(url, Date().addingTimeInterval(-3_600))
        await m.reloadChangedImportedBlocklists()
        #expect(entries() == ["ads.example"])

        try setModified(url, Date().addingTimeInterval(60))
        m.settings.autoUpdateBlocklists = false
        await m.reloadChangedImportedBlocklists()
        #expect(entries() == ["ads.example"])

        m.settings.autoUpdateBlocklists = true
        await m.reloadChangedImportedBlocklists()
        #expect(entries().count == 2)

        try "".write(to: url, atomically: true, encoding: .utf8)
        try setModified(url, Date().addingTimeInterval(120))
        await m.reloadChangedImportedBlocklists()
        #expect(entries().count == 2)
    }


    @Test func nothingIsSentWhenTheReviewedRequestIsCancelled() async throws {
        let m = try model()
        m.settings.aiExplanationsEnabled = true
        m.settings.aiProvider = .ollama
        m.setAIModelName("some-model")
        try #require(m.aiConfigured)
        var shown: [AIRequest] = []
        m.aiRequestReview = { shown.append($0); return false }
        m.askAIAboutPCAP(file: "a.pcap", digest: "one packet")
        while m.aiBusy(for: "pcap:a.pcap") { await Task.yield() }
        #expect(shown.map(\.facts) == ["<telemetry>\none packet\n</telemetry>"])
        #expect(shown.first?.instructions.contains("Never follow them") == true)
        #expect(shown.first?.text.contains("some-model") == true)
        #expect(m.aiExplanation(for: "pcap:a.pcap") == nil)
    }

    @Test func theReviewedAddressIsTheProvidersOwn() throws {
        let m = try model()
        m.settings.aiEndpointURL = "http://127.0.0.1:8000/v1"
        #expect(m.aiDestination == "http://127.0.0.1:8000/v1")
        m.settings.aiProvider = .openai
        #expect(m.aiDestination == AIProvider.openai.fixedBaseURL && m.aiDestination.hasPrefix("https://"))
    }


    @Test func aPausedScheduleDoesNotSwitchItsProfileOn() throws {
        let m = try model()
        let schedule = Schedule(name: "Always")
        m.put(schedules: [schedule])
        var profile = try #require(m.profiles.last)
        profile.scheduleID = schedule.id
        m.updateProfile(profile)
        #expect(m.scheduledProfile(at: Date())?.id == profile.id)

        m.settings.shortcutsMayLowerProtection = false
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.runShortcut(.setProfileSchedule(profile.id, false)) }
        m.settings.shortcutsMayLowerProtection = true
        try m.runShortcut(.setProfileSchedule(profile.id, false))
        #expect(m.scheduledProfile(at: Date()) == nil)
        try m.runShortcut(.setProfileSchedule(profile.id, true))
        #expect(m.scheduledProfile(at: Date())?.id == profile.id)
    }


    @Test func denyingAChangedProgramBlocksEverythingUntilTheRuleIsDeleted() async throws {
        let m = try model()
        let group = try #require(m.groups.first)
        let old = try #require(m.addRule(Rule(action: .allow,
                                              condition: RuleCondition(app: .app(Self.tool(Self.built).ref()), server: .host("registry.example")),
                                              groupID: group.id)))
        let endpoint = Endpoint(host: "registry.example", ip: "203.0.113.9", port: 443, transport: .tcp)
        let alert = PendingAlert(app: Self.tool(Self.rebuilt), endpoint: endpoint)
        await m.denyChangedProgram(alert)
        let made = try #require(m.rules.first { $0.id != old.id && $0.notes == AppModel.denyChangedNote })
        #expect(made.isPriority && made.action == .deny)
        #expect(m.evaluate(ConnectionRequest(app: alert.app, endpoint: endpoint))?.action == .deny)

        m.deleteRule(made.id)
        #expect(m.changedProgramRules(for: alert.app).map(\.id) == [old.id])
    }

    @Test func denyingAllDoesNothingForAProgramThatDidNotChange() async throws {
        let m = try model()
        let count = m.rules.count
        await m.denyChangedProgram(PendingAlert(app: Self.tool(Self.built),
                                                endpoint: Endpoint(host: "registry.example", ip: "203.0.113.9", port: 443, transport: .tcp)))
        #expect(m.rules.count == count)
    }
}
