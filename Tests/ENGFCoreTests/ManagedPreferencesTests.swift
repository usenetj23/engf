import Foundation
import Testing
@testable import ENGFCore

@Suite("Managed preferences file") struct ManagedPreferencesTests {
    static let domain = "io.github.usenetj23.engf.app"

    private static func folder() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("managed-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        return url
    }

    private static func write(_ preferences: [String: Any], in folder: URL) throws {
        let data = try PropertyListSerialization.data(fromPropertyList: preferences, format: .binary, options: 0)
        let url = ManagedPreferences.url(domain: domain, in: folder)
        try data.write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: url.path)
    }

    private static func read(_ folder: URL) -> ManagedPreferences.Reading {
        ManagedPreferences.read(domain: domain, in: folder, owner: getuid())
    }

    @Test func noFileIsNoManagedSettings() throws {
        let folder = try Self.folder()
        #expect(Self.read(folder) == .absent && ManagedPreferences.stamp(domain: Self.domain, in: folder) == nil)
    }

    @Test func aValidFileIsRead() throws {
        let folder = try Self.folder()
        try Self.write(["Mode": "silentDeny", "Rules": [["action": "deny", "domain": "example.com"]]], in: folder)
        guard case .valid(let settings, let payload) = Self.read(folder) else { Issue.record("refused"); return }
        #expect(settings == ManagedSettings(mode: .silentDeny, rules: [.init(action: .deny, server: .domain("example.com"))]))
        #expect(ManagedState(payload: payload).inForce == settings)
        #expect(ManagedPreferences.stamp(domain: Self.domain, in: folder) != nil)
    }

    @Test func aFileOthersCanWriteOrSomeoneElseOwnsIsRefused() throws {
        let folder = try Self.folder()
        try Self.write(["Mode": "alert"], in: folder)
        let url = ManagedPreferences.url(domain: Self.domain, in: folder)
        guard case .refused = ManagedPreferences.read(domain: Self.domain, in: folder, owner: getuid() &+ 1) else { Issue.record("accepted"); return }
        try FileManager.default.setAttributes([.posixPermissions: 0o666], ofItemAtPath: url.path)
        guard case .refused = Self.read(folder) else { Issue.record("accepted"); return }
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: url.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: folder.path)
        guard case .refused = Self.read(folder) else { Issue.record("accepted"); return }
    }

    @Test func aLinkIsRefused() throws {
        let (folder, elsewhere) = (try Self.folder(), try Self.folder())
        try Self.write(["Mode": "alert"], in: elsewhere)
        try FileManager.default.createSymbolicLink(at: ManagedPreferences.url(domain: Self.domain, in: folder),
                                                   withDestinationURL: ManagedPreferences.url(domain: Self.domain, in: elsewhere))
        guard case .refused = Self.read(folder) else { Issue.record("accepted"); return }
    }

    @Test func anInvalidEntryRefusesTheFile() throws {
        let folder = try Self.folder()
        try Self.write(["Mode": "silentDeny", "Rules": [["action": "deny", "port": 0]]], in: folder)
        guard case .refused(let reason) = Self.read(folder) else { Issue.record("accepted"); return }
        #expect(reason.contains("port"))
        try Data("not a property list".utf8).write(to: ManagedPreferences.url(domain: Self.domain, in: folder))
        guard case .refused = Self.read(folder) else { Issue.record("accepted"); return }
    }

    private static func valid(_ settings: ManagedSettings) -> ManagedPreferences.Reading { .valid(settings, payload: Data("{}".utf8)) }

    @Test func aRefusedReadingKeepsTheLastValidSettingsAndOnlyRemovalReleasesThem() {
        let strict = ManagedSettings(mode: .silentDeny)
        let t0 = Date()
        var state = ManagedState()
        #expect(state.take(Self.valid(strict), at: t0) && state.inForce == strict)
        #expect(!state.take(.refused("rule 1: action is missing"), at: t0) && state.inForce == strict && state.refusal != nil)
        #expect(!state.take(.absent, at: t0) && state.inForce == strict && state.awaitsRelease)
        #expect(state.take(.absent, at: t0 + ManagedState.releaseDelay) && state.inForce == nil && state.refusal == nil && !state.awaitsRelease)
        #expect(!state.take(.refused("bad"), at: t0) && state.inForce == nil)
    }

    @Test func aFileMissingOnlyForAMomentReleasesNothing() {
        let strict = ManagedSettings(mode: .silentDeny)
        let t0 = Date()
        var state = ManagedState()
        state.take(Self.valid(strict), at: t0)
        #expect(!state.take(.absent, at: t0) && !state.take(.absent, at: t0 + 10))
        #expect(!state.take(Self.valid(strict), at: t0 + 12) && !state.awaitsRelease)
        #expect(!state.take(.absent, at: t0 + 20) && !state.take(.absent, at: t0 + 30) && state.inForce == strict)
        #expect(state.take(.absent, at: t0 + 35) && state.inForce == nil)
    }

    @Test func aRefusalWithNothingInForceEndsAfterTheSameTime() {
        let t0 = Date(), delay = ManagedState.releaseDelay
        var state = ManagedState()
        state.take(.refused("first"), at: t0)
        #expect(!state.take(.absent, at: t0 + 1) && state.refusal == "first" && state.awaitsRelease)
        state.take(.refused("second"), at: t0 + 2)
        #expect(state.refusal == "second" && !state.awaitsRelease)
        state.take(.absent, at: t0 + 3)
        state.take(.absent, at: t0 + 2 + delay)
        #expect(state.refusal == "second")
        #expect(!state.take(.absent, at: t0 + 3 + delay) && state.refusal == nil && !state.awaitsRelease && !state.isRetried(at: t0 + 1_000))
        state.take(.absent, at: t0 + 2_000)
        #expect(!state.awaitsRelease, "nothing is held")
        state.take(.refused("third"), at: t0)
        state.take(.absent, at: t0)
        #expect(state.take(Self.valid(ManagedSettings(mode: .alert)), at: t0) && state.refusal == nil && !state.awaitsRelease)
    }

    @Test func aSavedPayloadIsCheckedAgainWhenRead() {
        #expect(ManagedState(payload: Data(#"{"Mode":"silentDeny"}"#.utf8)).inForce == ManagedSettings(mode: .silentDeny))
        #expect(ManagedState(payload: Data(#"{"Mode":"open"}"#.utf8)).inForce == nil)
        #expect(ManagedState(payload: Data("not json".utf8)).inForce == nil && ManagedState(payload: nil).payload == nil)
    }

    @Test func deeplyNestedOrHugePreferencesAreRefusedBeforeConversion() {
        var nested: Any = "deep"
        for _ in 0 ..< 12 { nested = [nested] }
        guard case .failure = ManagedSettings.check(["Extra": nested]) else { Issue.record("accepted"); return }
        guard case .failure = ManagedSettings.check(["Extra": Array(repeating: 1, count: 30_000)]) else { Issue.record("accepted"); return }
        guard case .success = ManagedSettings.check(["Mode": "alert", "PayloadVersion": 1]) else { Issue.record("refused"); return }
    }

    @Test func aRefusedFileIsReadAgainOnceAMinute() {
        let t0 = Date()
        var state = ManagedState()
        #expect(!state.isRetried(at: t0))
        state.take(.refused("bad"), at: t0)
        #expect(!state.isRetried(at: t0 + 59) && state.isRetried(at: t0 + 60))
        state.take(.refused("bad"), at: t0 + 60)
        #expect(!state.isRetried(at: t0 + 61))
        state.take(Self.valid(ManagedSettings()), at: t0 + 61)
        #expect(!state.isRetried(at: t0 + 1_000))
    }

    @Test func whatTheFilterHoldsIsTakenOnlyWhileTheFileIsRefusedAndNothingIsKnown() {
        let held = Data(#"{"LockSettings":true}"#.utf8)
        var state = ManagedState()
        #expect(!state.adopt(held: held) && state.inForce == nil)
        state.take(.refused("bad"), at: Date())
        #expect(!state.adopt(held: Data(#"{"LockSettings":1}"#.utf8)) && !state.adopt(held: Data()) && state.inForce == nil)
        #expect(state.adopt(held: held) && state.inForce == ManagedSettings(locksSettings: true) && state.payload == held && state.refusal != nil)
        #expect(!state.adopt(held: Data(#"{"Mode":"alert"}"#.utf8)) && state.inForce?.mode == nil)
    }

    @Test func aFifoIsRefused() throws {
        let folder = try Self.folder()
        #expect(mkfifo(ManagedPreferences.url(domain: Self.domain, in: folder).path, 0o644) == 0)
        guard case .refused = Self.read(folder) else { Issue.record("accepted"); return }
    }

    @Test func onlyTheStrictUnlockRightUnlocks() {
        let strict = ManagedPreferences.unlockRightRule
        #expect(ManagedPreferences.isSound(unlockRight: strict))
        #expect(!ManagedPreferences.isSound(unlockRight: [:]))
        #expect(!ManagedPreferences.isSound(unlockRight: ["class": "allow"]))
        #expect(!ManagedPreferences.isSound(unlockRight: strict.merging(["shared": true]) { $1 }))
        #expect(!ManagedPreferences.isSound(unlockRight: strict.merging(["timeout": 300]) { $1 }))
        let stored = strict.merging(["created": 1.0, "modified": 2.0, "identifier": "x", "requirement": "r", "default-prompt": [:], "tries": 10000]) { $1 }
        #expect(ManagedPreferences.isSound(unlockRight: stored))
        for key in ["entitled", "entitled-group", "vpn-entitled-group", "mechanisms", "rule", "unknown"] {
            #expect(!ManagedPreferences.isSound(unlockRight: strict.merging([key: true]) { $1 }), "\(key)")
        }
    }

    @Test func managedRulesHoldWithoutAnyConfiguration() throws {
        let settings = ManagedSettings(mode: .silentDeny, rules: [.init(action: .deny, server: .domain("example.com"))])
        guard case .success(let prepared) = ConfigurationGate.prepare(FilterConfiguration(), trustingVPN: false, activeKinds: nil, managed: settings,
                                                                      replacing: nil, inspectionInForce: InspectionSettings(), validating: false) else {
            Issue.record("not built"); return
        }
        let configuration = prepared.engine.configuration
        #expect(configuration.mode == .silentDeny && configuration.filterEnabled)
        #expect(configuration.rules.count == 1 && configuration.rules.allSatisfy(\.isManaged))
    }
}
